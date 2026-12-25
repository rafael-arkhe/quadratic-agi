"""Adaptador plugável de visão OCR/VLM com grounding ancorado ao `image_sha256`.

Substitui stubs sintéticos de avaliação visual por um pipeline único fail-closed que:
1. Impõe limites estritos de payload (`max_image_bytes`, `max_width`, `max_height`,
   MIME allowlist `image/png`, `image/jpeg`, `image/webp`) e valida cabeçalhos binários reais.
2. Verifica integridade `SHA-256` dos bytes da imagem contra `MultimodalAttachment.content_sha256`.
3. Extrai regiões textuais (`GroundedTextRegion`: `bbox`, `text`, `confidence`, `image_sha256`)
   via OCR local determinístico ou backend VLM HTTP compatível com vLLM/Ollama.

INVARIANTE CONSTITUCIONAL:
Este módulo usa exclusivamente a biblioteca padrão Python e `agi_core.langgraph_contract`,
e NUNCA importa `langgraph` nem `agi_core.copilot`.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import struct
import zlib
from collections.abc import Callable, Mapping, Sequence
from typing import Any, NoReturn

from agi_core.langgraph_contract import (
    GroundedTextRegion,
    LangGraphContractError,
    MediaModality,
    MultimodalAttachment,
    VisionDocumentExtraction,
    VisionOcrAdapter,
    VisionPayloadLimits,
)
from agi_core.runtime_client import (
    MAX_VISION_RESPONSE_BYTES,
    RuntimeClientError,
    fetch_bounded_http_bytes,
)

HttpVlmTransport = Callable[
    [str, Mapping[str, Any], Mapping[str, str], float],
    Mapping[str, Any],
]
LocalOcrCallable = Callable[
    [bytes, str, int, int],
    Sequence[Mapping[str, Any] | GroundedTextRegion],
]

_PNG_SIGNATURE: bytes = b"\x89PNG\r\n\x1a\n"
_ALLOWED_VISION_REGION_KEYS: frozenset[str] = frozenset(
    {"bbox", "text", "confidence", "image_sha256"}
)
_JPEG_SOF_MARKERS: frozenset[int] = frozenset(
    {
        0xC0,
        0xC1,
        0xC2,
        0xC3,
        0xC5,
        0xC6,
        0xC7,
        0xC9,
        0xCA,
        0xCB,
        0xCD,
        0xCE,
        0xCF,
    }
)


def _reject_non_finite_json_constant(token: str) -> NoReturn:
    """Rejeita fail-closed constantes JSON não-finitas (`NaN`, `Infinity`, `-Infinity`)."""
    raise LangGraphContractError(
        f"FAIL_CLOSED: constante JSON não-finita proibida no adaptador visual: {token!r}."
    )


def _strict_json_loads(raw: str) -> Any:
    """Desserializa JSON em modo estrito F0.1, rejeitando `NaN`/`Infinity` fail-closed."""
    return json.loads(raw, parse_constant=_reject_non_finite_json_constant)


def _parse_structured_ocr_text(
    raw_text: str,
    *,
    width: int,
    height: int,
    default_confidence: float = 0.95,
) -> list[dict[str, Any]]:
    """Converte metadado textual estruturado (JSON, `x,y,w,h|conf|texto` ou texto simples) em regiões."""
    cleaned = raw_text.strip()
    if not cleaned:
        return []

    if cleaned.startswith("{") or cleaned.startswith("["):
        try:
            parsed = _strict_json_loads(cleaned)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            if "grounded_regions" in parsed and isinstance(parsed["grounded_regions"], list):
                return [
                    dict(item) for item in parsed["grounded_regions"] if isinstance(item, Mapping)
                ]
            if "text" in parsed and "bbox" in parsed:
                return [parsed]
        elif isinstance(parsed, list):
            return [dict(item) for item in parsed if isinstance(item, Mapping)]

    if "|" in cleaned:
        parts = cleaned.split("|", 2)
        if len(parts) == 3:
            bbox_tokens = [tok.strip() for tok in parts[0].split(",")]
            if len(bbox_tokens) == 4 and all(tok.isdigit() for tok in bbox_tokens):
                try:
                    conf_val = float(parts[1].strip())
                except ValueError:
                    conf_val = default_confidence
                text_val = parts[2].strip()
                if text_val:
                    return [
                        {
                            "bbox": tuple(int(tok) for tok in bbox_tokens),
                            "confidence": conf_val,
                            "text": text_val,
                        }
                    ]

    return [
        {
            "bbox": (0, 0, width, height),
            "confidence": default_confidence,
            "text": cleaned,
        }
    ]


def _parse_png(raw: bytes) -> tuple[int, int, list[dict[str, Any]]]:
    if len(raw) < 33 or not raw.startswith(_PNG_SIGNATURE):
        raise LangGraphContractError("FAIL_CLOSED: cabeçalho binário PNG inválido ou truncado.")
    offset = 8
    width: int | None = None
    height: int | None = None
    regions: list[dict[str, Any]] = []
    saw_iend = False

    while offset + 12 <= len(raw):
        chunk_len = struct.unpack(">I", raw[offset : offset + 4])[0]
        chunk_type = raw[offset + 4 : offset + 8]
        data_start = offset + 8
        data_end = data_start + chunk_len
        if data_end + 4 > len(raw):
            raise LangGraphContractError(
                "FAIL_CLOSED: chunk PNG truncado além do tamanho do buffer."
            )
        chunk_data = raw[data_start:data_end]
        offset = data_end + 4

        if chunk_type == b"IHDR":
            if chunk_len != 13:
                raise LangGraphContractError("FAIL_CLOSED: chunk IHDR de PNG com tamanho inválido.")
            width, height = struct.unpack(">II", chunk_data[:8])
        elif chunk_type == b"tEXt" and width is not None and height is not None:
            sep = chunk_data.find(b"\x00")
            if sep != -1:
                value_bytes = chunk_data[sep + 1 :]
                text_str = value_bytes.decode("utf-8", errors="replace").strip()
                regions.extend(_parse_structured_ocr_text(text_str, width=width, height=height))
        elif chunk_type == b"iTXt" and width is not None and height is not None:
            sep = chunk_data.find(b"\x00")
            if sep != -1 and sep + 3 <= len(chunk_data):
                compression_flag = chunk_data[sep + 1]
                rest = chunk_data[sep + 3 :]
                lang_end = rest.find(b"\x00")
                if lang_end != -1:
                    after_lang = rest[lang_end + 1 :]
                    trans_end = after_lang.find(b"\x00")
                    if trans_end != -1:
                        text_payload = after_lang[trans_end + 1 :]
                        if compression_flag == 0:
                            text_str = text_payload.decode("utf-8", errors="replace").strip()
                            regions.extend(
                                _parse_structured_ocr_text(text_str, width=width, height=height)
                            )
        elif chunk_type == b"IEND":
            saw_iend = True
            break

    if width is None or height is None or width <= 0 or height <= 0 or not saw_iend:
        raise LangGraphContractError(
            "FAIL_CLOSED: imagem PNG sem IHDR válido ou sem marcador IEND."
        )
    return width, height, regions


def _parse_jpeg(raw: bytes) -> tuple[int, int, list[dict[str, Any]]]:
    if len(raw) < 4 or raw[:2] != b"\xff\xd8":
        raise LangGraphContractError("FAIL_CLOSED: cabeçalho binário JPEG inválido (SOI ausente).")
    offset = 2
    width: int | None = None
    height: int | None = None
    raw_comments: list[str] = []

    while offset + 1 < len(raw):
        if raw[offset] != 0xFF:
            raise LangGraphContractError("FAIL_CLOSED: estrutura de marcadores JPEG corrompida.")
        while offset < len(raw) and raw[offset] == 0xFF:
            offset += 1
        if offset >= len(raw):
            break
        marker = raw[offset]
        offset += 1

        if marker == 0xD9:  # EOI
            break
        if marker in (0xD8, 0x01) or (0xD0 <= marker <= 0xD7):
            continue
        if offset + 2 > len(raw):
            raise LangGraphContractError("FAIL_CLOSED: segmento JPEG truncado.")
        seg_len = struct.unpack(">H", raw[offset : offset + 2])[0]
        if seg_len < 2 or offset + seg_len > len(raw):
            raise LangGraphContractError("FAIL_CLOSED: comprimento de segmento JPEG inválido.")
        seg_data = raw[offset + 2 : offset + seg_len]
        offset += seg_len

        if marker in _JPEG_SOF_MARKERS:
            if len(seg_data) < 5:
                raise LangGraphContractError("FAIL_CLOSED: segmento SOF de JPEG truncado.")
            height, width = struct.unpack(">HH", seg_data[1:5])
        elif marker == 0xFE:  # COM
            comment_str = seg_data.decode("utf-8", errors="replace").strip()
            if comment_str:
                raw_comments.append(comment_str)
        elif marker == 0xDA:  # SOS
            break

    if width is None or height is None or width <= 0 or height <= 0:
        raise LangGraphContractError("FAIL_CLOSED: imagem JPEG sem segmento SOF válido.")
    regions: list[dict[str, Any]] = []
    for comment in raw_comments:
        regions.extend(_parse_structured_ocr_text(comment, width=width, height=height))
    return width, height, regions


def _parse_webp(raw: bytes) -> tuple[int, int, list[dict[str, Any]]]:
    if len(raw) < 16 or raw[:4] != b"RIFF" or raw[8:12] != b"WEBP":
        raise LangGraphContractError("FAIL_CLOSED: cabeçalho binário WebP inválido.")
    offset = 12
    width: int | None = None
    height: int | None = None
    raw_texts: list[str] = []

    while offset + 8 <= len(raw):
        chunk_fourcc = raw[offset : offset + 4]
        chunk_size = struct.unpack("<I", raw[offset + 4 : offset + 8])[0]
        data_start = offset + 8
        data_end = data_start + chunk_size
        if data_end > len(raw):
            raise LangGraphContractError("FAIL_CLOSED: chunk WebP truncado além do buffer.")
        chunk_data = raw[data_start:data_end]
        offset = data_end + (chunk_size % 2)

        if chunk_fourcc == b"VP8 " and width is None:
            if len(chunk_data) < 10 or chunk_data[3:6] != b"\x9d\x01\x2a":
                raise LangGraphContractError("FAIL_CLOSED: frame VP8 de WebP inválido.")
            raw_w, raw_h = struct.unpack("<HH", chunk_data[6:10])
            width = raw_w & 0x3FFF
            height = raw_h & 0x3FFF
        elif chunk_fourcc == b"VP8L" and width is None:
            if len(chunk_data) < 5 or chunk_data[0] != 0x2F:
                raise LangGraphContractError("FAIL_CLOSED: frame VP8L de WebP inválido.")
            bits = struct.unpack("<I", chunk_data[1:5])[0]
            width = (bits & 0x3FFF) + 1
            height = ((bits >> 14) & 0x3FFF) + 1
        elif chunk_fourcc == b"VP8X" and width is None:
            if len(chunk_data) < 10:
                raise LangGraphContractError("FAIL_CLOSED: chunk VP8X de WebP inválido.")
            width = int.from_bytes(chunk_data[4:7], "little") + 1
            height = int.from_bytes(chunk_data[7:10], "little") + 1
        elif chunk_fourcc in (b"TEXT", b"XMP "):
            text_str = chunk_data.decode("utf-8", errors="replace").strip()
            if text_str:
                raw_texts.append(text_str)

    if width is None or height is None or width <= 0 or height <= 0:
        raise LangGraphContractError("FAIL_CLOSED: imagem WebP sem dimensões válidas.")
    regions: list[dict[str, Any]] = []
    for text_item in raw_texts:
        regions.extend(_parse_structured_ocr_text(text_item, width=width, height=height))
    return width, height, regions


def parse_image_dimensions_and_text(
    raw: bytes,
    mime_type: str,
) -> tuple[int, int, list[dict[str, Any]]]:
    """Analisa cabeçalho binário real (`image/png`, `image/jpeg`, `image/webp`) em modo fail-closed."""
    cleaned_mime = mime_type.strip().lower()
    if cleaned_mime == "image/png":
        return _parse_png(raw)
    if cleaned_mime == "image/jpeg":
        return _parse_jpeg(raw)
    if cleaned_mime == "image/webp":
        return _parse_webp(raw)
    raise LangGraphContractError(
        f"FAIL_CLOSED: mime_type de imagem não suportado pelo parser binário: {cleaned_mime!r}."
    )


def _default_http_transport(
    url: str,
    payload: Mapping[str, Any],
    headers: Mapping[str, str],
    timeout_secs: float,
) -> Mapping[str, Any]:
    try:
        encoded = json.dumps(
            payload,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise LangGraphContractError(
            f"FAIL_CLOSED: payload HTTP do VLM não serializável em JSON estrito: {exc}"
        ) from exc
    try:
        response = fetch_bounded_http_bytes(
            url,
            method="POST",
            body=encoded,
            headers=dict(headers),
            timeout_secs=timeout_secs,
            max_bytes=MAX_VISION_RESPONSE_BYTES,
            body_limit_policy="reject",
        )
        raw_body = response.decode_text(encoding="utf-8", errors="strict")
    except (RuntimeClientError, UnicodeDecodeError) as exc:
        raise LangGraphContractError(
            f"FAIL_CLOSED: falha de transporte HTTP ao consultar VLM ({url}): {exc}"
        ) from exc
    try:
        parsed = _strict_json_loads(raw_body)
    except json.JSONDecodeError as exc:
        raise LangGraphContractError(
            f"FAIL_CLOSED: resposta HTTP do VLM não é JSON válido: {exc}"
        ) from exc
    if not isinstance(parsed, Mapping):
        raise LangGraphContractError("FAIL_CLOSED: resposta JSON do VLM deve ser objeto (Mapping).")
    return parsed


class VisionOcrGroundingAdapter:
    """Adaptador plugável de visão OCR/VLM (local determinístico ou HTTP vLLM/Ollama).

    Implementa o protocolo `VisionOcrAdapter` definido em `agi_core.langgraph_contract`.
    """

    def __init__(
        self,
        *,
        limits: VisionPayloadLimits | None = None,
        local_ocr_fn: LocalOcrCallable | None = None,
        http_endpoint: str | None = None,
        model_name: str = "qwen2.5-vl",
        api_key: str | None = None,
        timeout_secs: float = 10.0,
        http_transport: HttpVlmTransport | None = None,
        adapter_name: str | None = None,
    ) -> None:
        if limits is not None and not isinstance(limits, VisionPayloadLimits):
            raise LangGraphContractError(
                "FAIL_CLOSED: limits deve ser instância de VisionPayloadLimits."
            )
        self._limits = limits or VisionPayloadLimits()
        self._local_ocr_fn = local_ocr_fn

        cleaned_endpoint: str | None = None
        if http_endpoint is not None:
            if not isinstance(http_endpoint, str) or not (
                http_endpoint.strip().startswith("http://")
                or http_endpoint.strip().startswith("https://")
            ):
                raise LangGraphContractError(
                    "FAIL_CLOSED: http_endpoint do VLM deve usar esquema http:// ou https://."
                )
            cleaned_endpoint = http_endpoint.strip()
        self._http_endpoint = cleaned_endpoint

        if not isinstance(model_name, str) or not model_name.strip():
            raise LangGraphContractError("FAIL_CLOSED: model_name do VLM deve ser não vazio.")
        self._model_name = model_name.strip()
        self._api_key = api_key.strip() if isinstance(api_key, str) and api_key.strip() else None

        if (
            isinstance(timeout_secs, bool)
            or not isinstance(timeout_secs, (int, float))
            or not math.isfinite(float(timeout_secs))
            or float(timeout_secs) <= 0.0
        ):
            raise LangGraphContractError(
                "FAIL_CLOSED: timeout_secs do adaptador visual deve ser finito e positivo."
            )
        self._timeout_secs = float(timeout_secs)
        self._http_transport = http_transport or _default_http_transport

        if adapter_name is not None:
            if not isinstance(adapter_name, str) or not adapter_name.strip():
                raise LangGraphContractError("FAIL_CLOSED: adapter_name deve ser não vazio.")
            self._adapter_name = adapter_name.strip()
        elif self._http_endpoint is not None:
            self._adapter_name = f"http_vlm_ocr:{self._model_name}"
        elif self._local_ocr_fn is not None:
            self._adapter_name = "local_custom_ocr"
        else:
            self._adapter_name = "local_deterministic_ocr"

    @property
    def limits(self) -> VisionPayloadLimits:
        """Retorna os limites fail-closed configurados para o adaptador visual."""
        return self._limits

    @property
    def adapter_name(self) -> str:
        """Identificador estável do adaptador visual ativo."""
        return self._adapter_name

    def _extract_via_http_vlm(
        self,
        raw: bytes,
        *,
        mime_type: str,
        image_sha256: str,
        width: int,
        height: int,
    ) -> Sequence[Mapping[str, Any]]:
        assert self._http_endpoint is not None
        encoded_b64 = base64.b64encode(raw).decode("ascii")
        data_uri = f"data:{mime_type};base64,{encoded_b64}"
        request_payload: dict[str, Any] = {
            "model": self._model_name,
            "temperature": 0.0,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "Extraia todas as regiões textuais visíveis em JSON estrito no formato "
                        '{"grounded_regions":[{"bbox":[x,y,w,h],"text":"...","confidence":0.95}]}.'
                    ),
                },
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "text",
                            "text": (
                                f"OCR ancorado ao image_sha256={image_sha256} "
                                f"(dimensoes={width}x{height})."
                            ),
                        },
                        {
                            "type": "image_url",
                            "image_url": {"url": data_uri},
                        },
                    ],
                },
            ],
        }
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self._api_key is not None:
            headers["Authorization"] = f"Bearer {self._api_key}"

        response = self._http_transport(
            self._http_endpoint,
            request_payload,
            headers,
            self._timeout_secs,
        )
        if not isinstance(response, Mapping):
            raise LangGraphContractError(
                "FAIL_CLOSED: resposta do transporte VLM HTTP deve ser Mapping."
            )

        if "grounded_regions" in response and isinstance(response["grounded_regions"], Sequence):
            raw_regions = response["grounded_regions"]
        else:
            content: Any = None
            choices = response.get("choices")
            if isinstance(choices, Sequence) and choices:
                first_choice = choices[0]
                if isinstance(first_choice, Mapping):
                    message = first_choice.get("message")
                    if isinstance(message, Mapping):
                        content = message.get("content")
            if content is None and isinstance(response.get("message"), Mapping):
                content = response["message"].get("content")
            if content is None and "response" in response:
                content = response.get("response")

            if isinstance(content, str):
                try:
                    parsed_content = _strict_json_loads(content)
                except json.JSONDecodeError as exc:
                    raise LangGraphContractError(
                        f"FAIL_CLOSED: conteúdo retornado pelo VLM HTTP não é JSON válido: {exc}"
                    ) from exc
            elif isinstance(content, Mapping):
                parsed_content = content
            else:
                raise LangGraphContractError(
                    "FAIL_CLOSED: resposta VLM HTTP sem grounded_regions nem conteúdo JSON parseável."
                )

            if not isinstance(parsed_content, Mapping) or not isinstance(
                parsed_content.get("grounded_regions"), Sequence
            ):
                raise LangGraphContractError(
                    "FAIL_CLOSED: resposta VLM HTTP deve conter lista 'grounded_regions'."
                )
            raw_regions = parsed_content["grounded_regions"]

        normalized: list[Mapping[str, Any]] = []
        for entry in raw_regions:
            if not isinstance(entry, Mapping):
                raise LangGraphContractError(
                    "FAIL_CLOSED: cada entrada em grounded_regions do VLM HTTP deve ser Mapping."
                )
            normalized.append(entry)
        return normalized

    @staticmethod
    def _coerce_region(
        entry: Mapping[str, Any] | GroundedTextRegion,
        *,
        expected_image_sha256: str,
    ) -> GroundedTextRegion:
        if isinstance(entry, GroundedTextRegion):
            if not hmac.compare_digest(entry.image_sha256, expected_image_sha256):
                raise LangGraphContractError(
                    "FAIL_CLOSED: image_sha256 adulterado em GroundedTextRegion "
                    f"(esperado={expected_image_sha256}, recebido={entry.image_sha256})."
                )
            return entry
        if not isinstance(entry, Mapping):
            raise LangGraphContractError(
                "FAIL_CLOSED: região OCR deve ser GroundedTextRegion ou Mapping."
            )
        unknown_keys = sorted(
            key if isinstance(key, str) else repr(key)
            for key in entry
            if not isinstance(key, str) or key not in _ALLOWED_VISION_REGION_KEYS
        )
        if unknown_keys:
            raise LangGraphContractError(
                "FAIL_CLOSED: região OCR contém chaves não permitidas pelo esquema fechado: "
                f"{', '.join(unknown_keys)}."
            )
        declared_sha = entry.get("image_sha256")
        if declared_sha is not None:
            if not isinstance(declared_sha, str) or not hmac.compare_digest(
                declared_sha.strip().lower().removeprefix("0x"),
                expected_image_sha256,
            ):
                raise LangGraphContractError(
                    "FAIL_CLOSED: image_sha256 adulterado na região OCR "
                    f"(esperado={expected_image_sha256}, recebido={declared_sha!r})."
                )
        return GroundedTextRegion(
            bbox=entry.get("bbox"),  # type: ignore[arg-type]
            text=entry.get("text"),  # type: ignore[arg-type]
            confidence=entry.get("confidence", 0.95),  # type: ignore[arg-type]
            image_sha256=expected_image_sha256,
        )

    def extract(
        self,
        attachment: MultimodalAttachment,
        *,
        payload_bytes: bytes | None = None,
    ) -> VisionDocumentExtraction:
        """Valida payload visual em modo fail-closed e extrai `grounded_regions` ancoradas."""
        if not isinstance(attachment, MultimodalAttachment):
            raise LangGraphContractError(
                "FAIL_CLOSED: attachment deve ser instância de MultimodalAttachment."
            )
        if attachment.modality != MediaModality.IMAGE:
            raise LangGraphContractError(
                f"FAIL_CLOSED: VisionOcrGroundingAdapter aceita apenas modalidade 'image', "
                f"recebido {attachment.modality.value!r}."
            )

        raw_source = payload_bytes if payload_bytes is not None else attachment.payload_bytes
        if not isinstance(raw_source, (bytes, bytearray)) or len(raw_source) == 0:
            raise LangGraphContractError(
                "FAIL_CLOSED: payload binário da imagem ausente para extração OCR/grounding."
            )
        raw = bytes(raw_source)

        if len(raw) != attachment.size_bytes:
            raise LangGraphContractError(
                "FAIL_CLOSED: tamanho do payload binário diverge de attachment.size_bytes "
                f"(declarado={attachment.size_bytes}, real={len(raw)})."
            )
        actual_sha256 = hashlib.sha256(raw).hexdigest()
        if not hmac.compare_digest(actual_sha256, attachment.content_sha256):
            raise LangGraphContractError(
                "FAIL_CLOSED: image_sha256 adulterado ou divergente dos bytes da imagem "
                f"(declarado={attachment.content_sha256}, calculado={actual_sha256})."
            )

        # Valida MIME e tamanho máximo ANTES do parser binário.
        self._limits.validate_payload(
            mime_type=attachment.mime_type,
            size_bytes=len(raw),
        )

        width, height, embedded_regions = parse_image_dimensions_and_text(
            raw,
            attachment.mime_type,
        )

        # Valida resolução máxima contra max_width e max_height.
        self._limits.validate_payload(
            mime_type=attachment.mime_type,
            size_bytes=len(raw),
            width=width,
            height=height,
        )

        raw_regions: Sequence[Mapping[str, Any] | GroundedTextRegion]
        if self._http_endpoint is not None:
            raw_regions = self._extract_via_http_vlm(
                raw,
                mime_type=attachment.mime_type,
                image_sha256=attachment.content_sha256,
                width=width,
                height=height,
            )
        elif self._local_ocr_fn is not None:
            raw_regions = self._local_ocr_fn(raw, attachment.mime_type, width, height)
        else:
            raw_regions = embedded_regions

        if isinstance(raw_regions, (str, bytes)) or not isinstance(raw_regions, Sequence):
            raise LangGraphContractError(
                "FAIL_CLOSED: resultado do extrator OCR deve ser sequência de regiões."
            )
        if not raw_regions:
            raise LangGraphContractError(
                "FAIL_CLOSED: nenhuma região textual ancorada (grounded_regions) extraída da imagem."
            )

        grounded = tuple(
            self._coerce_region(entry, expected_image_sha256=attachment.content_sha256)
            for entry in raw_regions
        )
        return VisionDocumentExtraction(
            image_sha256=attachment.content_sha256,
            mime_type=attachment.mime_type,
            size_bytes=len(raw),
            width=width,
            height=height,
            grounded_regions=grounded,
            adapter_name=self._adapter_name,
        )


def build_deterministic_png_bytes(
    *,
    width: int = 1,
    height: int = 1,
    ocr_text: str | None = "ARKHE_TELEMETRY_FRAME_1X1",
    bbox: tuple[int, int, int, int] | None = None,
    confidence: float = 0.98,
) -> bytes:
    """Gera bytes PNG válidos e determinísticos com chunk `tEXt` opcional para OCR local."""
    if isinstance(width, bool) or not isinstance(width, int) or width <= 0:
        raise LangGraphContractError("FAIL_CLOSED: width do PNG deve ser inteiro positivo.")
    if isinstance(height, bool) or not isinstance(height, int) or height <= 0:
        raise LangGraphContractError("FAIL_CLOSED: height do PNG deve ser inteiro positivo.")

    def _chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    ihdr = _chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
    chunks = [_PNG_SIGNATURE, ihdr]
    if ocr_text is not None and ocr_text.strip():
        resolved_bbox = bbox if bbox is not None else (0, 0, width, height)
        x, y, w, h = resolved_bbox
        text_payload = f"{x},{y},{w},{h}|{confidence:.4f}|{ocr_text.strip()}".encode()
        chunks.append(_chunk(b"tEXt", b"arkhe_ocr\x00" + text_payload))
    # Scanline mínimo comprimido (suficiente para cabeçalho IHDR/IDAT/IEND válido e compacto).
    raw_scanline = b"\x00\x10\x20\x30"
    chunks.append(_chunk(b"IDAT", zlib.compress(raw_scanline, level=9)))
    chunks.append(_chunk(b"IEND", b""))
    return b"".join(chunks)


def build_deterministic_webp_bytes(
    *,
    width: int = 16,
    height: int = 16,
    ocr_text: str | None = "ARKHE_WEBP_FRAME",
    bbox: tuple[int, int, int, int] | None = None,
    confidence: float = 0.96,
) -> bytes:
    """Gera bytes WebP VP8L válidos e determinísticos com chunk `TEXT` opcional para OCR local."""
    if not (1 <= width <= 16384) or not (1 <= height <= 16384):
        raise LangGraphContractError("FAIL_CLOSED: dimensões WebP VP8L devem estar em [1, 16384].")
    bits = ((width - 1) & 0x3FFF) | (((height - 1) & 0x3FFF) << 14)
    vp8l_data = b"\x2f" + struct.pack("<I", bits)
    vp8l_chunk = b"VP8L" + struct.pack("<I", len(vp8l_data)) + vp8l_data + b"\x00"

    body = bytearray(b"WEBP")
    body.extend(vp8l_chunk)
    if ocr_text is not None and ocr_text.strip():
        resolved_bbox = bbox if bbox is not None else (0, 0, width, height)
        x, y, w, h = resolved_bbox
        text_data = f"{x},{y},{w},{h}|{confidence:.4f}|{ocr_text.strip()}".encode()
        body.extend(b"TEXT")
        body.extend(struct.pack("<I", len(text_data)))
        body.extend(text_data)
        if len(text_data) % 2 == 1:
            body.append(0)
    return b"RIFF" + struct.pack("<I", len(body)) + bytes(body)


def build_deterministic_jpeg_bytes(
    *,
    width: int = 16,
    height: int = 16,
    ocr_text: str | None = "ARKHE_JPEG_FRAME",
    bbox: tuple[int, int, int, int] | None = None,
    confidence: float = 0.97,
) -> bytes:
    """Gera bytes JPEG SOF0 válidos e determinísticos com segmento `COM` opcional para OCR local."""
    if not (1 <= width <= 65535) or not (1 <= height <= 65535):
        raise LangGraphContractError("FAIL_CLOSED: dimensões JPEG devem estar em [1, 65535].")
    parts = [b"\xff\xd8"]
    if ocr_text is not None and ocr_text.strip():
        resolved_bbox = bbox if bbox is not None else (0, 0, width, height)
        x, y, w, h = resolved_bbox
        comment_bytes = f"{x},{y},{w},{h}|{confidence:.4f}|{ocr_text.strip()}".encode()
        parts.append(b"\xff\xfe" + struct.pack(">H", len(comment_bytes) + 2) + comment_bytes)
    sof0_payload = struct.pack(">BHHB", 8, height, width, 1) + b"\x01\x11\x00"
    parts.append(b"\xff\xc0" + struct.pack(">H", len(sof0_payload) + 2) + sof0_payload)
    parts.append(b"\xff\xd9")
    return b"".join(parts)


assert isinstance(VisionOcrGroundingAdapter(), VisionOcrAdapter)

__all__ = [
    "HttpVlmTransport",
    "LocalOcrCallable",
    "VisionOcrGroundingAdapter",
    "build_deterministic_jpeg_bytes",
    "build_deterministic_png_bytes",
    "build_deterministic_webp_bytes",
    "parse_image_dimensions_and_text",
]
