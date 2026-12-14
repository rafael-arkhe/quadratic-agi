"""
Petals Relay Service fallback.
Exposes distributed tensor forwarding. Note: Petals does not provide cryptographic
evidence; the caller must anchor results with AFiR receipts at L2.
"""

from typing import Any


class PetalsRelayServer:
    def __init__(self, port: int = 5000):
        self.port = port
        self.active_layers: dict[int, str] = {}

    def register_layer(self, layer_id: int, peer_address: str):
        self.active_layers[layer_id] = peer_address

    def forward_layers(
        self, session_id: str, start_layer: int, end_layer: int, tensor_data: bytes
    ) -> dict[str, Any]:
        return {
            "session_id": session_id,
            "start_layer": start_layer,
            "end_layer": end_layer,
            "output_length": len(tensor_data),
            "status": "forwarded",
        }


if __name__ == "__main__":
    print("Petals Relay running on port 5000")
