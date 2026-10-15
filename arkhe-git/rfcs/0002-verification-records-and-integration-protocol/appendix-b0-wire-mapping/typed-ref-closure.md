# AKG-RFC-0002 Appendix B.0 — Typed-Ref Closure

**Status:** Normativo, Draft
**Profile:** AKG-CBOR-v1

Define as primitivas finais para fechar a representação wire (`typed_ref`, `result_value`, `subject_ref`).

## 1. `typed_ref`
Content-addressed type usado para substituir DSLs inline e descrições informais de `domain_ref`, `projection_ref` ou `ruleset_ref`.

```
typed_ref = {
  digest     : bstr32,         ; DEVE — BLAKE3-256 do objeto
  media_type : text            ; PODE — NFC 1..256
}
```

## 2. `result_value`
Tagged union restrita (sem floats, sem recursive unbounded depth).

```
result_value =
  { "kind": "bool",   "value": bool }
| { "kind": "int",    "value": uint }
| { "kind": "text",   "value": text }
| { "kind": "bytes",  "value": bstr }
| { "kind": "digest", "value": bstr32 }
| { "kind": "list",   "value": [result_value, ...] }
| { "kind": "map",    "value": {text_id: result_value, ...} }
```
`RV-1`: Max recursion = 8.
`RV-2`: List = order preserved. Map = semantic_set por key ordenada.

## 3. `subject_ref`
```
subject_ref =
  { "kind": "intent",   "value": bstr32 }
| { "kind": "claim",    "value": text_id }
| { "kind": "evidence", "value": bstr32 }
| { "kind": "external", "value": typed_ref }
```
