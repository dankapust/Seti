import csv
import json
import os
import tempfile
import pytest

from src.experiments.runner import (
    OverlayCluster,
    Stage6ExperimentRunner,
    compute_stats,
)


def test_compute_stats_p95_threshold():
    """ТЗ Раздел 15.3: p95 допускается только при >= 20 наблюдениях."""
    small = [1.0, 2.0, 3.0, 4.0, 5.0]
    s_small = compute_stats(small)
    assert s_small["count"] == 5
    assert s_small["min"] == 1.0
    assert s_small["max"] == 5.0
    assert s_small["median"] == 3.0
    assert s_small["mean"] == 3.0
    assert s_small["p95"] is None

    large = [float(i) for i in range(1, 31)]
    s_large = compute_stats(large)
    assert s_large["count"] == 30
    assert s_large["p95"] is not None
    assert s_large["p95"] >= 28.0


@pytest.mark.asyncio
async def test_cluster_bootstrap_schemes_and_non_degeneracy():
    """
    ТЗ Раздел 6 и 14: Проверка 4 схем bootstrap (star, ring, tree, multi-seed)
    и критерия невырожденности DHT (>= 80% узлов имеют < N - 1 контактов).
    """
    runner = Stage6ExperimentRunner(seed=42, n_nodes=12, k_size=4, alpha=3)
    results = await runner.run_bootstrap_comparison(
        schemes=("star", "ring", "tree", "multi-seed"),
        base_port=14000,
    )
    assert len(results) == 4
    for row in results:
        assert row["convergence_ms"] > 0
        assert row["passes_non_degeneracy"] is True, f"Схема {row['scheme']} выродилась: {row}"
        assert row["convergence_lookup_rate"] >= 0.8


@pytest.mark.asyncio
async def test_lookup_absent_targets_and_bootstrap_survival():
    """
    ТЗ Раздел 6 и 15.1: >= 30 контрольных поисков целей, отсутствующих в таблице инициатора,
    и продолжение работы DHT после отключения bootstrap-узла.
    """
    cluster = OverlayCluster(n_nodes=12, k_size=4, alpha=3, base_port=14500)
    await cluster.start_all()
    try:
        await cluster.bootstrap_scheme("star")
        runner = Stage6ExperimentRunner(seed=100, n_nodes=12, k_size=4, alpha=3)

        lookup_res = await runner.run_lookup_experiments(cluster, min_lookups=30)
        assert lookup_res["total_lookups"] == 30
        assert lookup_res["success_rate"] >= 0.90
        assert lookup_res["intermediate_used_count"] >= 25

        fail_res = await runner.run_failure_injections(cluster, keeper_injections=5)
        assert fail_res["bootstrap_shutdown_lookup_ok"] is True
        assert fail_res["keeper_failure_successes"] >= 4
        assert fail_res["lookup_candidate_failure_ok"] is True
    finally:
        await cluster.stop_all()


@pytest.mark.asyncio
async def test_stage6_full_export_csv_and_json():
    """ТЗ Раздел 15.3 и 19: Полный прогон Этапа 6 и проверка экспорта CSV и JSON."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        runner = Stage6ExperimentRunner(seed=2026, n_nodes=12, k_size=4, alpha=3)
        summary = await runner.run_all(output_dir=tmp_dir)

        assert summary["metadata"]["n_nodes"] == 12
        assert summary["dht_non_degeneracy"]["passes_80_percent_rule"] is True
        assert summary["lookup_experiments"]["total_lookups"] == 30
        assert summary["tunnel_experiments"]["messages_sent"] == 30
        assert summary["tunnel_experiments"]["messages_delivered"] == 30
        assert summary["tunnel_experiments"]["relay_failover_successes"] == 5

        expected_files = [
            "bootstrap_comparison.csv",
            "dht_lookups.csv",
            "tunnel_deliveries.csv",
            "failure_injections.csv",
            "summary.json",
        ]
        for fname in expected_files:
            fpath = os.path.join(tmp_dir, fname)
            assert os.path.exists(fpath), f"Отсутствует файл экспорта: {fname}"
            assert os.path.getsize(fpath) > 0

        with open(os.path.join(tmp_dir, "dht_lookups.csv"), encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
            assert len(rows) == 30

        with open(os.path.join(tmp_dir, "summary.json"), encoding="utf-8") as f:
            loaded = json.load(f)
            assert loaded["lookup_experiments"]["latency_ms"]["p95"] is not None
