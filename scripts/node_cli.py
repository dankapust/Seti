"""
Интерактивный консольный интерфейс узла P2P-сети (ТЗ Раздел 7: User Interface).
Позволяет запустить самостоятельный узел с параметрами из config/default.json,
подключиться к bootstrap-узлу и выполнять команды в реальном времени.

Пример:
  python scripts/node_cli.py --config config/default.json --port 9101 --bootstrap 127.0.0.1:9100
"""

import argparse
import asyncio
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.config import load_config
from src.node.kademlia_node import KademliaNode
from src.services.file_transfer import FileTransferService
from src.tunnel.pool import TunnelPool

if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")


HELP_TEXT = """
Доступные команды консоли узла:
  info                              - показать NodeID, порт и размер таблицы
  peers                             - вывести все контакты из K-Buckets
  buckets                           - статистика распределения по K-Buckets
  lookup <node_id_hex>              - выполнить итеративный Kademlia Lookup
  store                             - опубликовать подписанную NodeRecord (R=3)
  findval <key_hex>                 - найти NodeRecord в DHT по ключу
  send <node_id_hex> <текст>        - отправить сообщение через многопереходный туннель
  sendfile <node_id_hex> <путь>     - отправить файл блоками 48 КиБ через туннель
  history                           - история принятых сообщений и файлов
  help                              - показать эту справку
  quit / exit                       - сохранить таблицу маршрутизации и выйти
"""


async def interactive_loop(node: KademliaNode, ft_service: FileTransferService, pool: TunnelPool):
    print(HELP_TEXT)
    loop = asyncio.get_running_loop()

    while True:
        try:
            line = await loop.run_in_executor(None, lambda: input(f"[{node.node_id_hex}:{node.port}]> ").strip())
        except (EOFError, KeyboardInterrupt):
            break

        if not line:
            continue
        parts = line.split(maxsplit=2)
        cmd = parts[0].lower()

        if cmd in ("quit", "exit"):
            break
        elif cmd == "help":
            print(HELP_TEXT)
        elif cmd == "info":
            print(f"NodeID: {node.identity.node_id.hex()}")
            print(f"Адрес:  {node.host}:{node.port}")
            print(f"K={node.k_size}, ALPHA={node.alpha}, Контактов={node.routing_table.total_contacts_count()}")
        elif cmd == "peers":
            contacts = node.routing_table.get_closest_contacts(node.identity.node_id, 256)
            if not contacts:
                print("Таблица маршрутизации пуста.")
            for idx, c in enumerate(contacts, 1):
                print(f"  {idx}. {c.host}:{c.port} | NodeID={c.node_id.hex()[:16]}...")
        elif cmd == "buckets":
            dist = node.routing_table.get_bucket_distribution()
            if not dist:
                print("Нет активных корзин.")
            for b_idx, b_info in sorted(dist.items()):
                print(f"  Корзина {b_idx}: {b_info['count']}/{b_info['capacity']}")
        elif cmd == "lookup" and len(parts) >= 2:
            target = bytes.fromhex(parts[1])
            found = await node.lookup_node(target)
            print(f"Найдено {len(found)} ближайших узлов:")
            for c in found:
                print(f"  • {c.host}:{c.port} ({c.node_id.hex()[:16]}...)")
        elif cmd == "store":
            quorum, count = await node.publish_record(ttl_seconds=node.config.ttl_seconds)
            print(f"STORE завершён: quorum={quorum}, подтверждений={count}")
        elif cmd == "findval" and len(parts) >= 2:
            key = bytes.fromhex(parts[1])
            rec = await node.find_value(key)
            if rec:
                print(f"Найдена запись: owner={rec.node_id.hex()[:16]}..., endpoints={rec.addresses}, seq={rec.sequence_number}")
            else:
                print("Запись не найдена.")
        elif cmd == "send" and len(parts) >= 3:
            target_id = bytes.fromhex(parts[1])
            text = parts[2]
            all_c = node.routing_table.get_closest_contacts(target_id, 64)
            dest = next((c for c in all_c if c.node_id == target_id), None)
            relays = [c for c in all_c if c.node_id != target_id]
            if not dest or len(relays) < node.config.tunnel_min_relays:
                print("Недостаточно контактов в таблице для построения туннеля.")
                continue
            res = await pool.send_with_pool(dest, text.encode("utf-8"), relays, strategy="rated")
            print(f"Доставлено: status={res['status']}, path={res['path_display']}")
        elif cmd == "sendfile" and len(parts) >= 3:
            target_id = bytes.fromhex(parts[1])
            fpath = parts[2]
            if not os.path.exists(fpath):
                print(f"Файл не найден: {fpath}")
                continue
            all_c = node.routing_table.get_closest_contacts(target_id, 64)
            dest = next((c for c in all_c if c.node_id == target_id), None)
            relays = [c for c in all_c if c.node_id != target_id]
            if not dest or len(relays) < node.config.tunnel_min_relays:
                print("Недостаточно контактов в таблице для построения туннеля.")
                continue
            tunnel = await node.tunnel_manager.build_tunnel(dest, relays[:node.config.tunnel_min_relays])
            with open(fpath, "rb") as f:
                data = f.read()
            res = await ft_service.send_bytes(tunnel, os.path.basename(fpath), data)
            print(f"Файл отправлен: {res['total_chunks']} блоков, goodput={res['goodput_kbps']} КиБ/с")
        elif cmd == "history":
            print(f"Принято туннельных сообщений: {len(node.tunnel_manager.received_messages)}")
            for m in node.tunnel_manager.received_messages[-10:]:
                print(f"  • tunnel={m['tunnel_id'].hex()[:8]}, bytes={len(m['payload_bytes'])}, decrypted={m['is_decrypted']}")
        else:
            print("Неизвестная команда или не хватает аргументов. Введите 'help'.")


async def async_main(args):
    cfg = load_config(args.config)
    host = args.host or cfg.listen_host
    if host == "0.0.0.0":
        host = "127.0.0.1"
    port = args.port or cfg.listen_port
    state_dir = args.state_dir or f"{cfg.node_state_dir}_{port}"

    node = KademliaNode(state_dir=state_dir, host=host, port=port, config=cfg)
    ft_service = FileTransferService(
        node.tunnel_manager,
        receive_dir=os.path.join(state_dir, "received_files"),
        max_file_size=cfg.max_file_size_bytes,
        chunk_size=cfg.file_chunk_size,
    )
    pool = TunnelPool(node.tunnel_manager, pool_size=cfg.tunnel_pool_size)

    await node.start()
    print(f"Узел запущен: {host}:{port}, NodeID={node.identity.node_id.hex()[:16]}...")

    if args.bootstrap:
        b_host, b_port = args.bootstrap.rsplit(":", 1)
        await node.bootstrap(b_host, int(b_port))
    elif cfg.bootstrap_peers:
        await node.bootstrap_multi(cfg.bootstrap_peers)

    try:
        await interactive_loop(node, ft_service, pool)
    finally:
        await node.stop()
        print("Узел остановлен, таблица маршрутизации сохранена.")


def main():
    parser = argparse.ArgumentParser(description="CLI консольный интерфейс узла Kademlia Overlay")
    parser.add_argument("--config", default="config/default.json", help="Путь к JSON-конфигурации")
    parser.add_argument("--host", default=None, help="IP-адрес прослушивания")
    parser.add_argument("--port", type=int, default=None, help="TCP-порт узла")
    parser.add_argument("--state-dir", default=None, help="Каталог состояния узла")
    parser.add_argument("--bootstrap", default=None, help="Адрес bootstrap-узла host:port")
    args = parser.parse_args()
    asyncio.run(async_main(args))


if __name__ == "__main__":
    main()
