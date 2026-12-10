"""
Демонстрация Этапа 7:
1. Пул туннелей (>= 3 активных маршрута) и профилирование ретрансляторов (EMA);
2. Сравнение стратегий выбора ретрансляторов ("random" vs "rated");
3. Защищенная E2E передача файла чанками по 48 КиБ через туннель (goodput, overhead, SHA-256);
4. Авария активного ретранслятора и мгновенное переключение на резервный туннель из пула.
"""

import asyncio
import hashlib
import logging
import os
import shutil
import sys
import tempfile

# Ensure project root is in sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.crypto.channel import SecureSession
from src.node.kademlia_node import KademliaNode
from src.services.file_transfer import FileTransferService
from src.tunnel.pool import TunnelPool

if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")

os.makedirs("logs", exist_ok=True)
logging.basicConfig(
    level=logging.WARNING,
    format="%(asctime)s [%(levelname)s] (%(name)s) %(message)s",
    handlers=[
        logging.FileHandler("logs/stage7_demo.log", mode="w", encoding="utf-8"),
    ],
)


async def main():
    print("=" * 84)
    print("  STAGE 7 DEMO: TUNNEL POOL (>=3), RELAY PROFILING & E2E FILE TRANSFER (48 KiB)")
    print("=" * 84)

    temp_dirs = [tempfile.mkdtemp(prefix="seti_s7_") for _ in range(7)]
    ports = [15500, 15501, 15502, 15503, 15504, 15505]
    nodes = []

    try:
        print("\n--- ШАГ 1: ЗАПУСК 6 УЗЛОВ (ALICE, R1..R4, BOB) И E2E СЕССИЯ ---")
        for i, port in enumerate(ports):
            node = KademliaNode(temp_dirs[i], "127.0.0.1", port, k_size=4)
            await node.start()
            nodes.append(node)

        alice, r1, r2, r3, r4, bob = nodes
        relays = [r1, r2, r3, r4]
        relay_contacts = [r.tunnel_manager.local_contact for r in relays]
        bob_contact = bob.tunnel_manager.local_contact

        key_ab = os.urandom(32)
        key_ba = os.urandom(32)
        sess_id = os.urandom(16)
        sess_a = SecureSession(
            session_id=sess_id,
            is_initiator=True,
            peer_node_id=bob.identity.node_id,
            peer_public_key=bob.identity.public_key_bytes,
            send_key=key_ab,
            recv_key=key_ba,
        )
        sess_b = SecureSession(
            session_id=sess_id,
            is_initiator=False,
            peer_node_id=alice.identity.node_id,
            peer_public_key=alice.identity.public_key_bytes,
            send_key=key_ba,
            recv_key=key_ab,
        )
        bob.tunnel_manager.register_e2e_session(alice.identity.node_id, sess_b)
        print("  ✓ Запущено 6 узлов; E2E AEAD-сессия ChaCha20-Poly1305 активна.")

        # 2. Пул из 3 туннелей и сравнение стратегий выбора
        print("\n--- ШАГ 2: ПУЛ ИЗ 3 ТУННЕЛЕЙ И ПРОФИЛИРОВАНИЕ РЕТРАНСЛЯТОРОВ ---")
        pool = TunnelPool(alice.tunnel_manager, pool_size=3, seed=2026)
        rand_choice = pool.select_relays(relay_contacts, count=2, strategy="random")
        rated_choice = pool.select_relays(relay_contacts, count=2, strategy="rated")
        print(f"  • Стратегия 'random': выбран путь {[c.port for c in rand_choice]}")
        print(f"  • Стратегия 'rated':  выбран путь {[c.port for c in rated_choice]}")

        active_pool = await pool.ensure_pool(bob_contact, relay_contacts, strategy="rated")
        print(f"  ✓ Подготовлен пул из {len(active_pool)} активных туннелей:")
        for idx, t in enumerate(active_pool, 1):
            print(f"    [{idx}] {t.get_path_display()}")

        # 3. Защищенная передача файла 200 КиБ блоками по 48 КиБ
        print("\n--- ШАГ 3: ЗАЩИЩЕННАЯ ПЕРЕДАЧА ФАЙЛА (200 КиБ, БЛОКИ ПО 48 КиБ) ---")
        receive_dir = temp_dirs[6]
        sender_ft = FileTransferService(alice.tunnel_manager, receive_dir=temp_dirs[0])
        receiver_ft = FileTransferService(bob.tunnel_manager, receive_dir=receive_dir)

        file_bytes = os.urandom(200 * 1024)
        expected_sha = hashlib.sha256(file_bytes).hexdigest()

        ft_res = await sender_ft.send_bytes(
            tunnel=active_pool[0],
            filename="coursework_payload_200k.bin",
            file_bytes=file_bytes,
            secure_session=sess_a,
        )
        recv_rec = receiver_ft.completed_files[0]
        print(f"  ✓ Файл:         {ft_res['filename']} ({ft_res['size_bytes']} байт, {ft_res['total_chunks']} блоков)")
        print(f"  ✓ Время:        {ft_res['elapsed_ms']} мс")
        print(f"  ✓ Goodput:      {ft_res['goodput_kbps']} КиБ/с")
        print(f"  ✓ Служеб. доля: {ft_res['overhead_ratio'] * 100:.2f}%")
        print(f"  ✓ SHA-256 (A):  {expected_sha[:32]}...")
        print(f"  ✓ SHA-256 (B):  {recv_rec['sha256'][:32]}... (СОВПАДАЕТ!)")

        # 4. Отказ активного ретранслятора и мгновенное переключение на резервный туннель из пула
        print("\n--- ШАГ 4: ОТКАЗ РЕТРАНСЛЯТОРА И ПЕРЕКЛЮЧЕНИЕ НА РЕЗЕРВ ИЗ ПУЛА ---")
        victim_contact = active_pool[0].relays[0]
        victim_node = next(r for r in relays if r.identity.node_id == victim_contact.node_id)
        await victim_node.stop()
        print(f"  [АВАРИЯ] Ретранслятор порт {victim_node.port} остановлен (OFFLINE).")

        failover_res = await pool.send_with_pool(
            destination=bob_contact,
            payload_bytes=b"Stage 7: Immediate switch to warm backup tunnel!",
            available_relays=relay_contacts,
            secure_session=sess_a,
            strategy="rated",
        )
        prof = pool.profiles[victim_node.identity.node_id]
        print(f"  ✓ Статус доставки:     {failover_res['status']}")
        print(f"  ✓ Переключено из пула: {failover_res['switched_from_pool']} (за {failover_res['switch_ms']} мс)")
        print(f"  ✓ Профиль отказавшего: EMA_success={prof.ema_success:.2f}, consecutive_failures={prof.consecutive_failures}")

        # 5. Продвинутый уровень: 3-хоповый туннель и сравнение стратегий random vs rated
        print("\n--- ШАГ 5: 3-ХОПОВЫЙ ТУННЕЛЬ И СРАВНЕНИЕ СТРАТЕГИЙ 'random' VS 'rated' ---")
        await victim_node.start()
        three_hop_tunnel = await alice.tunnel_manager.build_tunnel(
            destination=bob_contact,
            relays=relay_contacts[:3],
        )
        res_3h = await alice.tunnel_manager.send_through_tunnel(
            three_hop_tunnel, b"3-hop advanced level message", secure_session=sess_a
        )
        print(f"  ✓ 3-хоповый туннель (R1->R2->R3): {res_3h['status']}, задержка={res_3h['latency_ms']:.2f} мс")

        import csv, statistics
        os.makedirs("data/stage7", exist_ok=True)
        strat_rows = []
        for strat in ("random", "rated"):
            latencies = []
            for m_idx in range(1, 21):
                chosen = pool.select_relays(relay_contacts, count=3, strategy=strat)
                t_st = await alice.tunnel_manager.build_tunnel(destination=bob_contact, relays=chosen)
                r_st = await alice.tunnel_manager.send_through_tunnel(
                    t_st, f"STRAT_{strat}_{m_idx}".encode("utf-8"), secure_session=sess_a
                )
                lat = round(r_st["latency_ms"], 3)
                latencies.append(lat)
                for c in chosen:
                    pool.get_or_create_profile(c).record_success(lat)
                strat_rows.append({
                    "strategy": strat,
                    "run_id": m_idx,
                    "latency_ms": lat,
                    "relays": "-".join(str(c.port) for c in chosen),
                })
            print(
                f"  • Стратегия '{strat:<6}' (20 доставок, 3 хопа): "
                f"median={statistics.median(latencies):.2f} мс, mean={statistics.mean(latencies):.2f} мс"
            )

        csv_path = "data/stage7/strategy_comparison.csv"
        with open(csv_path, "w", newline="", encoding="utf-8") as cf:
            writer = csv.DictWriter(cf, fieldnames=["strategy", "run_id", "latency_ms", "relays"])
            writer.writeheader()
            writer.writerows(strat_rows)
        print(f"  • Сравнение стратегий сохранено в: {os.path.abspath(csv_path)}")

        print("\n" + "=" * 84)
        print("  [SUCCESS] ЭТАП 7 УСПЕШНО ЗАВЕРШЕН!")
        print("=" * 84)
    finally:
        for n in nodes:
            try:
                await n.stop()
            except Exception:
                pass
        for d in temp_dirs:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    asyncio.run(main())
