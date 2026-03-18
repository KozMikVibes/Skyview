from services.metrics_service import executive_metrics


def test_executive_metrics_empty():
    import pandas as pd
    metrics = executive_metrics(pd.DataFrame(), pd.DataFrame())
    assert metrics["open_incidents"] == 0
    assert metrics["high_critical"] == 0
    assert metrics["new_indicators"] == 0
