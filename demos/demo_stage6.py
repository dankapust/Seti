"""
Демонстрация Этапа 6: Масштабирование сети (N=14), сравнение 4 схем bootstrap,
проверка невырожденности DHT, массовые замеры и экспорт сырых метрик в CSV/JSON.
"""

import argparse
import asyncio
import logging
import os
import sys

# Ensure project root is in sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.config import load_config
from src.experiments.runner import Stage6ExperimentRunner

if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")

os.makedirs("logs", exist_ok=True)
logging.basicConfig(
    level=logging.WARNING,
    format="%(asctime)s [%(levelname)s] (%(name)s) %(message)s",
    handlers=[
        logging.FileHandler("logs/stage6_demo.log", mode="w", encoding="utf-8"),
    ],
)


async def main():
    parser = argparse.ArgumentParser(description="Stage 6 Experiment Runner")
    parser.add_argument("--advanced", action="store_true", help="Продвинутый уровень: N=20 узлов")
    args, _ = parser.parse_known_args()

    cfg = load_config("config/default.json")
    n_nodes = 20 if args.advanced else cfg.experiment_nodes
    k_size = cfg.k_bucket_size
    alpha = cfg.alpha
    runs_per_scheme = 5
    output_dir = "data/stage6"

    print("=" * 84)
    print(f"  STAGE 6 DEMO: SCALING (N={n_nodes}), BOOTSTRAP SCHEMES, FAULT INJECTIONS & METRICS")
    print("=" * 84)

    print(
        f"\nПараметры эксперимента: N={n_nodes} узлов, k={k_size}, ALPHA={alpha}, R=3, "
        f"bootstrap_runs={runs_per_scheme}, seed=2026"
    )
    print(
        "Запуск серии испытаний (4 схемы bootstrap x 5 запусков = 20 кластеров, "
        "30+ lookups, 30+ туннелей, 10+ отказов)...\n"
    )

    runner = Stage6ExperimentRunner(seed=2026, n_nodes=n_nodes, k_size=k_size, alpha=alpha)
    summary = await runner.run_all(output_dir=output_dir, runs_per_scheme=runs_per_scheme)

    print("--- 1. СРАВНЕНИЕ 4 СХЕМ BOOTSTRAP (5 НЕЗАВИСИМЫХ ЗАПУСКОВ НА СХЕМУ) ---")
    print(f"{'Схема':<12} | {'Среднее (мс)':<12} | {'Медиана (мс)':<12} | {'Ср. таблица':<11} | {'< N-1 доля':<10} | {'Статус'}")
    print("-" * 84)
    for b in summary["bootstrap_comparison"]:
        status = "OK (>=80%)" if b["passes_non_degeneracy"] else "FAIL"
        cstats = b["convergence_stats"]
        print(
            f"{b['scheme']:<12} | {cstats['mean']:<12.2f} | {cstats['median']:<12.2f} | "
            f"{b['avg_table_size']:<11.2f} | {b['non_degenerate_ratio']*100:<9.1f}% | {status}"
        )

    non_deg = summary["dht_non_degeneracy"]
    print(f"\n--- 2. НЕВЫРОЖДЕННОСТЬ ОСНОВНОГО КЛАСТЕРА (ТЗ РАЗДЕЛ 6) ---")
    print(f"  • Узлов с таблицей < N-1 ({n_nodes-1}): {non_deg['non_full_nodes']}/{n_nodes} ({non_deg['non_degenerate_ratio']*100:.1f}%)")
    print(f"  • Размеры таблиц: min={non_deg['min_table_size']}, avg={non_deg['avg_table_size']}, max={non_deg['max_table_size']}")
    print(f"  • Среднее число активных K-Buckets: {non_deg['avg_active_buckets']}")

    lk = summary["lookup_experiments"]
    lat = lk["latency_ms"]
    print(f"\n--- 3. КОНТРОЛЬНЫЕ ЗАПРОСЫ FIND_NODE (N={lk['total_lookups']}) ---")
    print(f"  • Успешно найдено: {lk['success_count']}/{lk['total_lookups']} ({lk['success_rate']*100:.1f}%)")
    print(f"  • Через промежуточные DHT-узлы: {lk['intermediate_used_count']}/{lk['total_lookups']}")
    print(f"  • Задержка (мс): min={lat['min']}, median={lat['median']}, mean={lat['mean']}, p95={lat['p95']}, max={lat['max']}")
    print(f"  • Среднее число RPC: {lk['rpc_count']['mean']}, среднее итераций: {lk['iterations']['mean']}")

    tun = summary["tunnel_experiments"]
    tlat = tun["e2e_latency_ms"]
    rlat = tun["relay_failover_ms"]
    print(f"\n--- 4. ТУННЕЛЬНЫЕ ПЕРЕДАЧИ (N={tun['messages_sent']}) И ОТКАЗЫ РЕТРАНСЛЯТОРОВ (N={tun['relay_failure_injections']}) ---")
    print(f"  • Построение туннеля: {tun['initial_tunnel_build_ms']} мс")
    print(f"  • Доставлено E2E сообщений: {tun['messages_delivered']}/{tun['messages_sent']}")
    print(f"  • E2E задержка (мс): min={tlat['min']}, median={tlat['median']}, mean={tlat['mean']}, p95={tlat['p95']}, max={tlat['max']}")
    print(f"  • Успешных автоперестроений при отказе ретранслятора: {tun['relay_failover_successes']}/{tun['relay_failure_injections']}")
    print(f"  • Время восстановления (мс): min={rlat['min']}, median={rlat['median']}, mean={rlat['mean']}, max={rlat['max']}")

    fl = summary["failure_experiments"]
    print(f"\n--- 5. ИНЪЕКЦИИ ОТКАЗОВ DHT И ХРАНИЛИЩА ---")
    print(f"  • Работа lookup после отключения bootstrap-узла: {'OK' if fl['bootstrap_shutdown_lookup_ok'] else 'FAIL'}")
    print(f"  • Инъекции отказа хранителя (FIND_VALUE): {fl['keeper_failure_successes']}/{fl['keeper_failure_injections']} успешно")
    print(f"  • Работа lookup при отказе промежуточного кандидата: {'OK' if fl['lookup_candidate_failure_ok'] else 'FAIL'}")

    print(f"\n--- 6. ЭКСПОРТ СЫРЫХ ЭКСПЕРИМЕНТАЛЬНЫХ ДАННЫХ ---")
    for fname in ("bootstrap_comparison.csv", "dht_lookups.csv", "tunnel_deliveries.csv", "failure_injections.csv", "summary.json"):
        fpath = os.path.abspath(os.path.join(output_dir, fname))
        print(f"  • {fpath}")

    print("\n" + "=" * 84)
    print(f"  [SUCCESS] ЭТАП 6 ЗАВЕРШЕН ЗА {summary['metadata']['total_duration_sec']} СЕК!")
    print("=" * 84)


if __name__ == "__main__":
    asyncio.run(main())
