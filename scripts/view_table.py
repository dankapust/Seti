"""
Утилита инспекции бинарной таблицы маршрутизации Kademlia (MessagePack).
Позволяет в удобном человекочитаемом виде просмотреть сохраненные корзины и контакты узла.
"""

import sys
import os
import hashlib
from datetime import datetime

# UTF-8 for Windows console
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8")

try:
    import msgpack
except ImportError:
    print("Ошибка: библиотека msgpack не установлена. Запустите: pip install msgpack")
    sys.exit(1)


def inspect_routing_file(file_path: str):
    if not os.path.exists(file_path):
        print(f"[ОШИБКА] Файл не найден: {file_path}")
        return

    with open(file_path, "rb") as f:
        raw_bytes = f.read()

    try:
        data = msgpack.unpackb(raw_bytes, raw=False)
    except Exception as e:
        print(f"[ОШИБКА] Не удалось разобрать MessagePack: {e}")
        return

    local_id = data.get("local_node_id")
    local_id_hex = local_id.hex() if isinstance(local_id, bytes) else str(local_id)
    k_size = data.get("k_size", 4)
    contacts = data.get("contacts", [])

    print("\n" + "=" * 90)
    print(f"  ИНСПЕКЦИЯ ТАБЛИЦЫ МАРШРУТИЗАЦИИ: {os.path.normpath(file_path)}")
    print("=" * 90)
    print(f"  • Версия формата:       {data.get('version', 1)}")
    print(f"  • Локальный NodeID:     {local_id_hex}")
    print(f"  • Емкость корзины (k):  {k_size}")
    print(f"  • Размер файла на диске:{len(raw_bytes)} байт (бинарный MessagePack)")
    print(f"  • Всего контактов:      {len(contacts)}")
    print("-" * 90)

    if not contacts:
        print("  Таблица маршрутизации пуста (нет сохраненных контактов).")
        print("=" * 90 + "\n")
        return

    print(f"  {'#':<3} | {'IP-Адрес:Порт':<22} | {'NodeID (SHA-256)':<24} | {'Anti-Spoofing':<14} | {'Last Seen':<19}")
    print("-" * 90)

    for i, c in enumerate(contacts, 1):
        node_id = c.get("node_id")
        pub_key = c.get("identity_public_key")
        host = c.get("host", "unknown")
        port = c.get("port", 0)
        endpoint = f"{host}:{port}"
        
        node_id_hex = node_id.hex()[:16] + "..." if isinstance(node_id, bytes) else str(node_id)[:16]
        
        # Проверка Anti-Spoofing (NodeID == SHA-256(PubKey))
        is_valid = False
        if isinstance(node_id, bytes) and isinstance(pub_key, bytes):
            is_valid = (node_id == hashlib.sha256(pub_key).digest())
        status_str = "✓ VALID" if is_valid else "✗ INVALID"

        last_seen = c.get("last_seen_ms", 0)
        if last_seen > 0:
            dt_str = datetime.fromtimestamp(last_seen / 1000.0).strftime("%Y-%m-%d %H:%M:%S")
        else:
            dt_str = "n/a"

        print(f"  {i:<3} | {endpoint:<22} | {node_id_hex:<24} | {status_str:<14} | {dt_str:<19}")

    print("=" * 90 + "\n")


def main():
    if len(sys.argv) > 1:
        target_path = sys.argv[1]
        inspect_routing_file(target_path)
    else:
        # Автоматический поиск файлов в каталоге state/
        state_dir = "state"
        found = []
        if os.path.exists(state_dir):
            for root, _, files in os.walk(state_dir):
                for f in files:
                    if f == "routing_table.msgpack":
                        found.append(os.path.join(root, f))
        
        if not found:
            print("Не указан файл и не найдено таблиц в каталоге state/.")
            print("Использование: python scripts/view_table.py <путь_к_routing_table.msgpack>")
            return

        print(f"Найдено {len(found)} файлов таблиц маршрутизации в каталоге state/:")
        for p in found:
            inspect_routing_file(p)


if __name__ == "__main__":
    main()
