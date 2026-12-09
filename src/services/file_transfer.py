"""
Прикладной сервис защищенной передачи файлов через оверлейные туннели (Этап 7 / ТЗ Раздел 13.2).
Реализует:
- разбиение на блоки 48 КиБ (<= 60 КиБ, укладывается в MAX_FRAME_PAYLOAD = 64 КиБ после AEAD);
- нумерацию блоков и обнаружение дубликатов;
- безопасную санитизацию имен файлов (только в выделенный каталог);
- ограничение максимального размера файла;
- итоговую проверку целостности по SHA-256;
- удаление незавершенных приемов по тайм-ауту;
- расчет goodput полезной нагрузки (КБ/с) и доли служебного трафика.
"""

import hashlib
import logging
import os
import re
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

import msgpack

from src.crypto.channel import SecureSession
from src.routing.contact import Contact
from src.tunnel.tunnel import Tunnel, TunnelManager

logger = logging.getLogger(__name__)

DEFAULT_CHUNK_SIZE = 48 * 1024  # 49 152 байт (48 КиБ <= 60 КиБ по ТЗ Раздел 13.2)
DEFAULT_MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 МиБ


class FileTransferError(Exception):
    """Ошибка прикладного сервиса передачи файлов."""
    pass


def sanitize_filename(filename: str) -> str:
    """
    Очищает имя файла от путей и опасных символов (защита от Path Traversal).
    Разрешает запись строго в выделенный каталог receive_dir.
    """
    base = os.path.basename(filename.replace("\\", "/")).strip()
    if not base or base in (".", ".."):
        raise FileTransferError(f"Недопустимое имя файла: {filename!r}")
    safe = re.sub(r"[^a-zA-Z0-9._-]", "_", base)
    if safe.startswith("."):
        safe = "file" + safe
    return safe


class FileTransferService:
    """Сервис отправки и приема файлов поверх многопереходного туннеля."""

    def __init__(
        self,
        tunnel_manager: TunnelManager,
        receive_dir: str,
        max_file_size: int = DEFAULT_MAX_FILE_SIZE,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        transfer_timeout_sec: float = 30.0,
    ):
        self.tunnel_manager = tunnel_manager
        self.receive_dir = os.path.abspath(receive_dir)
        os.makedirs(self.receive_dir, exist_ok=True)
        self.max_file_size = max_file_size
        self.chunk_size = chunk_size
        self.transfer_timeout_sec = transfer_timeout_sec

        # Незавершенные входящие передачи: transfer_id -> state dict
        self.incoming_transfers: Dict[bytes, Dict[str, Any]] = {}
        # Завершенные и проверенные по SHA-256 файлы
        self.completed_files: List[Dict[str, Any]] = []

        self.tunnel_manager.register_message_callback(self._on_tunnel_message)

    def _on_tunnel_message(self, record: Dict[str, Any]):
        """Обрабатывает входящие сообщения из туннеля, относящиеся к передаче файлов."""
        raw_bytes = record.get("payload_bytes")
        if not isinstance(raw_bytes, (bytes, bytearray)):
            return
        try:
            msg = msgpack.unpackb(raw_bytes, raw=False)
        except Exception:
            return
        if not isinstance(msg, dict) or "ft_type" not in msg:
            return

        ft_type = msg.get("ft_type")
        transfer_id = msg.get("transfer_id")
        if not isinstance(transfer_id, bytes):
            return

        if ft_type == "FILE_META":
            self._handle_meta(transfer_id, msg)
        elif ft_type == "FILE_CHUNK":
            self._handle_chunk(transfer_id, msg)

    def _handle_meta(self, transfer_id: bytes, msg: Dict[str, Any]):
        raw_name = msg.get("filename", "")
        size_bytes = int(msg.get("size_bytes", -1))
        sha256_hex = str(msg.get("sha256", ""))
        total_chunks = int(msg.get("total_chunks", 0))

        if size_bytes < 0 or size_bytes > self.max_file_size:
            logger.warning(f"Отклонен файл превышающий лимит размера: {size_bytes} > {self.max_file_size}")
            return
        try:
            safe_name = sanitize_filename(str(raw_name))
        except FileTransferError as e:
            logger.warning(f"Отклонено небезопасное имя файла: {e}")
            return

        self.incoming_transfers[transfer_id] = {
            "filename": safe_name,
            "size_bytes": size_bytes,
            "sha256": sha256_hex,
            "total_chunks": total_chunks,
            "chunks": {},
            "duplicate_chunks": 0,
            "started_at": time.time(),
            "last_activity": time.time(),
        }

    def _handle_chunk(self, transfer_id: bytes, msg: Dict[str, Any]):
        state = self.incoming_transfers.get(transfer_id)
        if state is None:
            return

        idx = int(msg.get("chunk_index", -1))
        data = msg.get("data")
        if idx < 0 or idx >= state["total_chunks"] or not isinstance(data, (bytes, bytearray)):
            return

        state["last_activity"] = time.time()
        if idx in state["chunks"]:
            state["duplicate_chunks"] += 1
            return

        state["chunks"][idx] = bytes(data)

        if len(state["chunks"]) == state["total_chunks"]:
            self._finalize_transfer(transfer_id)

    def _finalize_transfer(self, transfer_id: bytes):
        state = self.incoming_transfers.pop(transfer_id, None)
        if state is None:
            return

        assembled = b"".join(state["chunks"][i] for i in range(state["total_chunks"]))
        actual_sha = hashlib.sha256(assembled).hexdigest()

        if len(assembled) != state["size_bytes"] or actual_sha != state["sha256"]:
            logger.error(
                f"Ошибка SHA-256 при сборке файла {state['filename']}: "
                f"ожидалось {state['sha256']}, получено {actual_sha}"
            )
            return

        target_path = os.path.join(self.receive_dir, state["filename"])
        with open(target_path, "wb") as f:
            f.write(assembled)

        self.completed_files.append({
            "transfer_id": transfer_id.hex()[:8],
            "filename": state["filename"],
            "path": target_path,
            "size_bytes": len(assembled),
            "sha256": actual_sha,
            "total_chunks": state["total_chunks"],
            "duplicate_chunks": state["duplicate_chunks"],
            "elapsed_sec": round(time.time() - state["started_at"], 4),
        })
        logger.info(f"Файл {state['filename']} ({len(assembled)} Б) успешно принят и проверен по SHA-256.")

    def cleanup_expired_transfers(self, now: Optional[float] = None) -> int:
        """Удаляет незавершенные приемы файлов, превысившие тайм-аут (ТЗ Раздел 13.2)."""
        current = now if now is not None else time.time()
        expired_ids = [
            tid for tid, st in self.incoming_transfers.items()
            if (current - st["last_activity"]) > self.transfer_timeout_sec
        ]
        for tid in expired_ids:
            st = self.incoming_transfers.pop(tid)
            logger.warning(f"Удален незавершенный файл {st['filename']} по тайм-ауту.")
        return len(expired_ids)

    async def send_bytes(
        self,
        tunnel: Tunnel,
        filename: str,
        file_bytes: bytes,
        secure_session: Optional[SecureSession] = None,
    ) -> Dict[str, Any]:
        """Разбивает данные на блоки <= chunk_size и передает их по туннелю с TUNNEL_ACK."""
        if len(file_bytes) > self.max_file_size:
            raise FileTransferError(f"Файл превышает максимальный размер: {len(file_bytes)} > {self.max_file_size}")

        safe_name = sanitize_filename(filename)
        transfer_id = uuid.uuid4().bytes
        sha256_hex = hashlib.sha256(file_bytes).hexdigest()

        chunks: List[bytes] = [
            file_bytes[i : i + self.chunk_size]
            for i in range(0, len(file_bytes), self.chunk_size)
        ] or [b""]
        total_chunks = len(chunks)

        t0 = time.perf_counter()
        wire_payload_bytes = 0

        # 1. Отправляем метаданные
        meta_blob = msgpack.packb({
            "ft_type": "FILE_META",
            "transfer_id": transfer_id,
            "filename": safe_name,
            "size_bytes": len(file_bytes),
            "sha256": sha256_hex,
            "total_chunks": total_chunks,
            "chunk_size": self.chunk_size,
        }, use_bin_type=True)
        wire_payload_bytes += len(meta_blob)
        await self.tunnel_manager.send_through_tunnel(tunnel, meta_blob, secure_session=secure_session)

        # 2. Отправляем пронумерованные блоки с подтверждением каждого блока через TUNNEL_ACK
        for idx, chunk in enumerate(chunks):
            chunk_blob = msgpack.packb({
                "ft_type": "FILE_CHUNK",
                "transfer_id": transfer_id,
                "chunk_index": idx,
                "data": chunk,
            }, use_bin_type=True)
            wire_payload_bytes += len(chunk_blob)
            await self.tunnel_manager.send_through_tunnel(tunnel, chunk_blob, secure_session=secure_session)

        elapsed_sec = max(1e-6, time.perf_counter() - t0)
        goodput_kbps = round((len(file_bytes) / 1024.0) / elapsed_sec, 2)
        overhead_bytes = max(0, wire_payload_bytes - len(file_bytes))
        overhead_ratio = round(overhead_bytes / wire_payload_bytes, 4) if wire_payload_bytes else 0.0

        return {
            "transfer_id": transfer_id.hex()[:8],
            "filename": safe_name,
            "size_bytes": len(file_bytes),
            "sha256": sha256_hex,
            "total_chunks": total_chunks,
            "elapsed_ms": round(elapsed_sec * 1000.0, 2),
            "goodput_kbps": goodput_kbps,
            "wire_payload_bytes": wire_payload_bytes,
            "overhead_ratio": overhead_ratio,
        }
