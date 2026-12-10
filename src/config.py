"""
Единый загрузчик конфигурации узла и экспериментов (ТЗ Раздел 14).
Позволяет изменять параметры сети, Kademlia, репликации, туннелей и файлов
в config/default.json без правки исходного кода.
"""

import json
import os
from dataclasses import dataclass, field
from typing import List, Tuple


@dataclass
class NodeConfig:
    node_state_dir: str = "./state/node"
    listen_host: str = "0.0.0.0"
    listen_port: int = 9101
    bootstrap_peers: List[Tuple[str, int]] = field(default_factory=list)
    node_id_bits: int = 256
    k_bucket_size: int = 4
    alpha: int = 3
    connect_timeout_ms: int = 3000
    read_timeout_ms: int = 5000
    ping_timeout_ms: int = 5000
    max_frame_payload: int = 65536
    replication_factor: int = 3
    ttl_seconds: int = 180
    republish_interval_seconds: int = 60
    tunnel_min_relays: int = 2
    tunnel_pool_size: int = 3
    file_chunk_size: int = 49152
    max_file_size_bytes: int = 10485760
    experiment_nodes: int = 14
    protocol_version: int = 1
    log_level: str = "INFO"

    @property
    def connect_timeout_sec(self) -> float:
        return self.connect_timeout_ms / 1000.0

    @property
    def read_timeout_sec(self) -> float:
        return self.read_timeout_ms / 1000.0

    @property
    def ping_timeout_sec(self) -> float:
        return self.ping_timeout_ms / 1000.0


def load_config(path: str = "config/default.json") -> NodeConfig:
    """Загружает конфигурацию из JSON-файла, используя значения по умолчанию при отсутствии ключей."""
    cfg = NodeConfig()
    if not path or not os.path.exists(path):
        return cfg

    with open(path, "r", encoding="utf-8") as f:
        raw = json.load(f)

    peers: List[Tuple[str, int]] = []
    for item in raw.get("BOOTSTRAP_PEERS", []):
        if isinstance(item, dict) and "host" in item and "port" in item:
            peers.append((str(item["host"]), int(item["port"])))
        elif isinstance(item, str) and ":" in item:
            h, p = item.rsplit(":", 1)
            peers.append((h, int(p)))

    cfg.node_state_dir = str(raw.get("NODE_STATE_DIR", cfg.node_state_dir))
    cfg.listen_host = str(raw.get("LISTEN_HOST", cfg.listen_host))
    cfg.listen_port = int(raw.get("LISTEN_PORT", cfg.listen_port))
    cfg.bootstrap_peers = peers
    cfg.node_id_bits = int(raw.get("NODE_ID_BITS", cfg.node_id_bits))
    cfg.k_bucket_size = int(raw.get("K_BUCKET_SIZE", cfg.k_bucket_size))
    cfg.alpha = int(raw.get("ALPHA", cfg.alpha))
    cfg.connect_timeout_ms = int(raw.get("CONNECT_TIMEOUT_MS", cfg.connect_timeout_ms))
    cfg.read_timeout_ms = int(raw.get("READ_TIMEOUT_MS", cfg.read_timeout_ms))
    cfg.ping_timeout_ms = int(raw.get("PING_TIMEOUT_MS", cfg.ping_timeout_ms))
    cfg.max_frame_payload = int(raw.get("MAX_FRAME_PAYLOAD", cfg.max_frame_payload))
    cfg.replication_factor = int(raw.get("REPLICATION_FACTOR", cfg.replication_factor))
    cfg.ttl_seconds = int(raw.get("TTL_SECONDS", cfg.ttl_seconds))
    cfg.republish_interval_seconds = int(raw.get("REPUBLISH_INTERVAL_SECONDS", cfg.republish_interval_seconds))
    cfg.tunnel_min_relays = int(raw.get("TUNNEL_MIN_RELAYS", cfg.tunnel_min_relays))
    cfg.tunnel_pool_size = int(raw.get("TUNNEL_POOL_SIZE", cfg.tunnel_pool_size))
    cfg.file_chunk_size = int(raw.get("FILE_CHUNK_SIZE", cfg.file_chunk_size))
    cfg.max_file_size_bytes = int(raw.get("MAX_FILE_SIZE_BYTES", cfg.max_file_size_bytes))
    cfg.experiment_nodes = int(raw.get("EXPERIMENT_NODES", cfg.experiment_nodes))
    cfg.protocol_version = int(raw.get("PROTOCOL_VERSION", cfg.protocol_version))
    cfg.log_level = str(raw.get("LOG_LEVEL", cfg.log_level))
    return cfg
