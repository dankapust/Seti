"""
Скрипт построения графиков экспериментальных результатов из сырых CSV-файлов (Этап 8 / ТЗ Раздел 15.3, 19).
Читает данные из data/stage6/*.csv и сохраняет графики в data/stage6/charts/*.png.
"""

import csv
import os
import statistics
import sys
from collections import defaultdict

if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8")

try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
except ImportError:
    print("Ошибка: библиотека matplotlib не установлена. Запустите: pip install matplotlib")
    sys.exit(1)


def read_csv_rows(path: str):
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def plot_bootstrap_comparison(csv_path: str, out_path: str):
    rows = read_csv_rows(csv_path)
    by_scheme = defaultdict(list)
    table_by_scheme = defaultdict(list)
    for r in rows:
        by_scheme[r["scheme"]].append(float(r["convergence_ms"]))
        table_by_scheme[r["scheme"]].append(float(r["avg_table_size"]))

    schemes = list(by_scheme.keys())
    means = [statistics.mean(by_scheme[s]) for s in schemes]
    medians = [statistics.median(by_scheme[s]) for s in schemes]
    tables = [statistics.mean(table_by_scheme[s]) for s in schemes]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.5), dpi=150)

    x = range(len(schemes))
    w = 0.35
    ax1.bar([i - w / 2 for i in x], means, width=w, label="Среднее (мс)", color="#2b6cb0")
    ax1.bar([i + w / 2 for i in x], medians, width=w, label="Медиана (мс)", color="#63b3ed")
    ax1.set_xticks(list(x))
    ax1.set_xticklabels(schemes)
    ax1.set_ylabel("Время сходимости (мс)")
    ax1.set_title("Сравнение сходимости 4 схем Bootstrap (N=14, 5 запусков)")
    ax1.grid(axis="y", linestyle="--", alpha=0.5)
    ax1.legend()

    ax2.bar(list(x), tables, width=0.5, color="#38a169")
    ax2.axhline(13, color="#e53e3e", linestyle="--", label="Граница вырождения (N-1=13)")
    ax2.set_xticks(list(x))
    ax2.set_xticklabels(schemes)
    ax2.set_ylabel("Среднее число контактов в таблице")
    ax2.set_title("Невырожденность DHT по схемам Bootstrap")
    ax2.set_ylim(0, 14.5)
    ax2.grid(axis="y", linestyle="--", alpha=0.5)
    ax2.legend()

    plt.tight_layout()
    plt.savefig(out_path)
    plt.close(fig)


def plot_lookup_latency(csv_path: str, out_path: str):
    rows = read_csv_rows(csv_path)
    latencies = [float(r["elapsed_ms"]) for r in rows]
    sorted_lat = sorted(latencies)
    med = statistics.median(latencies)
    mean_v = statistics.mean(latencies)
    p95 = sorted_lat[int(0.95 * (len(sorted_lat) - 1))] if len(sorted_lat) >= 20 else None

    fig, ax = plt.subplots(figsize=(8.5, 4.2), dpi=150)
    ax.hist(latencies, bins=10, color="#3182ce", edgecolor="white", alpha=0.85)
    ax.axvline(med, color="#2f855a", linestyle="-", linewidth=2, label=f"Медиана = {med:.2f} мс")
    ax.axvline(mean_v, color="#d69e2e", linestyle="--", linewidth=2, label=f"Среднее = {mean_v:.2f} мс")
    if p95 is not None:
        ax.axvline(p95, color="#e53e3e", linestyle=":", linewidth=2, label=f"p95 = {p95:.2f} мс")

    ax.set_xlabel("Длительность FIND_NODE (мс)")
    ax.set_ylabel("Число запросов")
    ax.set_title(f"Распределение задержки контрольных DHT Lookup (n={len(latencies)})")
    ax.grid(axis="y", linestyle="--", alpha=0.5)
    ax.legend()

    plt.tight_layout()
    plt.savefig(out_path)
    plt.close(fig)


def plot_tunnel_latency(csv_path: str, out_path: str):
    rows = read_csv_rows(csv_path)
    msg_ids = [int(r["msg_id"]) for r in rows]
    latencies = [float(r["e2e_latency_ms"]) for r in rows]
    med = statistics.median(latencies)
    sorted_lat = sorted(latencies)
    p95 = sorted_lat[int(0.95 * (len(sorted_lat) - 1))] if len(sorted_lat) >= 20 else None

    fig, ax = plt.subplots(figsize=(9, 4.2), dpi=150)
    ax.plot(msg_ids, latencies, marker="o", linewidth=1.8, markersize=4.5, color="#805ad5", label="E2E задержка (мс)")
    ax.axhline(med, color="#2f855a", linestyle="--", linewidth=1.5, label=f"Медиана = {med:.2f} мс")
    if p95 is not None:
        ax.axhline(p95, color="#e53e3e", linestyle=":", linewidth=1.5, label=f"p95 = {p95:.2f} мс")

    ax.set_xlabel("Порядковый номер сообщения в сессии")
    ax.set_ylabel("E2E задержка доставки (мс)")
    ax.set_title(f"Задержка доставки через 2-переходный E2E AEAD туннель (n={len(latencies)})")
    ax.grid(True, linestyle="--", alpha=0.5)
    ax.legend()

    plt.tight_layout()
    plt.savefig(out_path)
    plt.close(fig)


def plot_failure_recovery(csv_path: str, out_path: str):
    rows = read_csv_rows(csv_path)
    by_scenario = defaultdict(list)
    for r in rows:
        by_scenario[r["scenario"]].append(float(r["recovery_ms"]))

    labels = []
    medians = []
    colors = []
    name_map = {
        "bootstrap_shutdown": "Отключение\nBootstrap",
        "keeper_failure": "Отказ хранителя\n(FIND_VALUE)",
        "lookup_candidate_failure": "Отказ кандидата\nпри Lookup",
        "relay_failure_rebuild": "Отказ ретранслятора\n(перестроение)",
    }
    color_map = {
        "bootstrap_shutdown": "#38a169",
        "keeper_failure": "#dd6b20",
        "lookup_candidate_failure": "#3182ce",
        "relay_failure_rebuild": "#e53e3e",
    }
    for sc, vals in by_scenario.items():
        labels.append(name_map.get(sc, sc))
        medians.append(statistics.median(vals))
        colors.append(color_map.get(sc, "#4a5568"))

    fig, ax = plt.subplots(figsize=(8.5, 4.2), dpi=150)
    bars = ax.bar(labels, medians, color=colors, width=0.5)
    for bar, val in zip(bars, medians):
        ax.text(bar.get_x() + bar.get_width() / 2, val + 35, f"{val:.1f} мс", ha="center", va="bottom", fontsize=9)

    ax.set_ylabel("Медианное время восстановления (мс)")
    ax.set_title("Время восстановления при инъекциях отказов (ТЗ Раздел 15)")
    ax.set_ylim(0, max(medians) * 1.18 if medians else 100)
    ax.grid(axis="y", linestyle="--", alpha=0.5)

    plt.tight_layout()
    plt.savefig(out_path)
    plt.close(fig)


def plot_strategy_comparison(csv_path: str, out_path: str):
    if not os.path.exists(csv_path):
        return
    rows = read_csv_rows(csv_path)
    by_strat = defaultdict(list)
    for r in rows:
        by_strat[r["strategy"]].append(float(r["latency_ms"]))

    strategies = list(by_strat.keys())
    means = [statistics.mean(by_strat[s]) for s in strategies]
    medians = [statistics.median(by_strat[s]) for s in strategies]

    fig, ax = plt.subplots(figsize=(7.5, 4.0), dpi=150)
    x = range(len(strategies))
    w = 0.35
    ax.bar([i - w / 2 for i in x], means, width=w, label="Среднее (мс)", color="#2b6cb0")
    ax.bar([i + w / 2 for i in x], medians, width=w, label="Медиана (мс)", color="#48bb78")
    ax.set_xticks(list(x))
    ax.set_xticklabels(strategies)
    ax.set_ylabel("E2E задержка (мс)")
    ax.set_title("Сравнение стратегий выбора 3 ретрансляторов: random vs rated")
    ax.grid(axis="y", linestyle="--", alpha=0.5)
    ax.legend()

    plt.tight_layout()
    plt.savefig(out_path)
    plt.close(fig)


def main():
    data_dir = "data/stage6"
    charts_dir = os.path.join(data_dir, "charts")
    os.makedirs(charts_dir, exist_ok=True)

    plot_bootstrap_comparison(
        os.path.join(data_dir, "bootstrap_comparison.csv"),
        os.path.join(charts_dir, "bootstrap_convergence.png"),
    )
    plot_lookup_latency(
        os.path.join(data_dir, "dht_lookups.csv"),
        os.path.join(charts_dir, "dht_lookup_latency.png"),
    )
    plot_tunnel_latency(
        os.path.join(data_dir, "tunnel_deliveries.csv"),
        os.path.join(charts_dir, "tunnel_e2e_latency.png"),
    )
    plot_failure_recovery(
        os.path.join(data_dir, "failure_injections.csv"),
        os.path.join(charts_dir, "failure_recovery.png"),
    )
    plot_strategy_comparison(
        os.path.join("data", "stage7", "strategy_comparison.csv"),
        os.path.join(charts_dir, "strategy_comparison.png"),
    )

    print("Графики успешно построены из сырых CSV в каталоге:", os.path.abspath(charts_dir))
    for fname in sorted(os.listdir(charts_dir)):
        print("  •", os.path.join(charts_dir, fname))


if __name__ == "__main__":
    main()
