"""Exercise the Streamlit entry point and real file uploader widgets offline."""
from streamlit.testing.v1 import AppTest

from helpers import APP, FIXTURES


def start():
    app = AppTest.from_file(str(APP), default_timeout=12).run()
    assert not app.exception
    return app


def navigate(app, page):
    app.radio(key="nav").set_value(page).run()
    assert not app.exception


def upload(app, name, data=None):
    content = (FIXTURES / f"demo_{name.lower()}.json").read_bytes() if data is None else data
    app.file_uploader(key="file_0_" + name).upload("test.json", content, "application/json").run()
    assert not app.exception


def test_overview_results_and_filter():
    app = start()
    assert len(app.metric) == 4
    assert len(app.dataframe[0].value) == 4
    navigate(app, "Assessment Results")
    assert len(app.dataframe[0].value) == 20
    app.text_input[0].set_value("NET-02").run()
    assert len(app.dataframe[0].value) == 1
    app.selectbox(key="res_status").set_value("FAIL").run()
    assert not app.dataframe and app.info
    app.text_input[0].set_value("").run()
    app.selectbox(key="res_status").set_value("All").run()
    app.radio(key="active").set_value("After").run()
    app.checkbox[0].check().run()
    assert len(app.dataframe[0].value) == 1
    assert any("group permission" in t.value for t in app.text)
    assert not app.exception


def test_import_pair_and_clear():
    app = start()
    app.radio(key="mode").set_value("Import JSON").run()
    assert not app.metric
    upload(app, "Before")
    assert len(app.metric) == 4
    # A distinct serialization must not silently select the bundled comparison;
    # the shared backend comparator computes it instead.
    upload(app, "After", (FIXTURES / "demo_after.json").read_bytes() + b" ")
    navigate(app, "Before/After")
    assert len(app.dataframe) == 3
    assert any("Computed by the backend comparator" in c.value for c in app.caption)
    upload(app, "Comparison")
    assert len(app.dataframe[-1].value) == 20
    navigate(app, "Reports & Methodology")
    assert len(app.get("download_button")) == 6
    app.button[0].click().run()
    assert not app.get("download_button") and not app.exception
    navigate(app, "Overview")
    assert not app.metric


def test_invalid_file_does_not_fall_back_to_demo():
    app = start()
    app.radio(key="mode").set_value("Import JSON").run()
    upload(app, "Before", b"{")
    assert app.error and not app.metric
    app.radio(key="mode").set_value("Demo (synthetic)").run()
    navigate(app, "Before/After")
    assert len(app.dataframe) == 3
    navigate(app, "Reports & Methodology")
    assert len(app.get("download_button")) == 6


def test_exact_demo_pair_and_rejected_override():
    app = start()
    app.radio(key="mode").set_value("Import JSON").run()
    upload(app, "Before")
    upload(app, "After")
    navigate(app, "Before/After")
    assert len(app.dataframe) == 3
    upload(app, "Comparison", b"{}")
    assert not app.dataframe and app.error
    navigate(app, "Reports & Methodology")
    assert len(app.get("download_button")) == 4


def test_all_na_overview_and_reports(demo_before):
    import json
    from helpers import revalidate_summary
    for row in demo_before["results"]:
        row.update(status="N/A", na_reason="Outside test scope", error_detail=None,
                   saved_evidence=[], runtime_evidence=[], confirmed_violations=[])
    app = start()
    app.radio(key="mode").set_value("Import JSON").run()
    upload(app, "Before", json.dumps(revalidate_summary(demo_before)).encode())
    assert [card.value for card in app.metric] == ["20", "Not evaluated", "0.0%", "Not evaluated"]
    navigate(app, "Reports & Methodology")
    assert len(app.get("download_button")) == 4


def test_selected_snapshot_survives_comparison():
    app = start()
    app.radio(key="active").set_value("After").run()
    navigate(app, "Before/After")
    navigate(app, "Reports & Methodology")
    assert app.radio(key="active").value == "After"


def test_original_json_download_keeps_input_bytes(monkeypatch):
    import streamlit as st
    downloads = {}

    def capture(label, data, *args, **kwargs):
        downloads[label] = data

    monkeypatch.setattr(st, "download_button", capture)
    app = start()
    app.radio(key="mode").set_value("Import JSON").run()
    original = b"  " + (FIXTURES / "demo_before.json").read_bytes() + b"\r\n"
    upload(app, "Before", original)
    navigate(app, "Reports & Methodology")
    assert downloads["Original JSON"] == original
    assert downloads["Export PDF Report"].startswith(b"%PDF-1.")


def test_comparison_pdf_download_registered(monkeypatch):
    import streamlit as st
    downloads = {}

    def capture(label, data, file_name=None, *args, **kwargs):
        downloads[label] = (file_name, data)

    monkeypatch.setattr(st, "download_button", capture)
    app = start()
    navigate(app, "Reports & Methodology")
    assert downloads["Export PDF Report"][0] == "CLSA_Assessment_Report.pdf"
    assert downloads["Export PDF Report"][1].startswith(b"%PDF-1.")
    assert downloads["Export Before/After PDF"][0] == "CLSA_Before_After_Report.pdf"
    assert downloads["Export Before/After PDF"][1].startswith(b"%PDF-1.")


def test_all_fail_overview_and_reports(demo_before):
    import json
    from helpers import revalidate_summary
    for row in demo_before["results"]:
        row.update(
            status="FAIL",
            na_reason=None,
            error_detail=None,
            partial_scan=False,
            reason="Failed in all-FAIL dashboard test.",
            confirmed_violations=[f"{row['check_id']} violation"],
        )
    app = start()
    app.radio(key="mode").set_value("Import JSON").run()
    upload(app, "Before", json.dumps(revalidate_summary(demo_before)).encode())
    assert [card.value for card in app.metric] == ["20", "0.0%", "100.0%", "100.0%"]
    navigate(app, "Assessment Results")
    assert len(app.dataframe[0].value) == 20
    navigate(app, "Reports & Methodology")
    assert len(app.get("download_button")) == 4


def test_dashboard_preserves_historical_timestamp_in_local_timezone(demo_before):
    import json
    from helpers import revalidate_summary
    demo_before["started_utc"] = "2025-03-14T17:00:00Z"
    demo_before["finished_utc"] = "2025-03-14T17:15:00Z"
    for row in demo_before["results"]:
        for bucket in ("saved_evidence", "runtime_evidence"):
            for item in row[bucket]:
                item["collected_utc"] = "2025-03-14T17:10:00Z"
    app = start()
    app.radio(key="mode").set_value("Import JSON").run()
    upload(app, "Before", json.dumps(revalidate_summary(demo_before)).encode())
    texts = "\n".join(t.value for t in app.text)
    assert "2025-03-15 00:15:00 +07 (2025-03-14 17:15:00 UTC)" in texts
    assert "2025-03-15 00:00:00 +07 (2025-03-14 17:00:00 UTC)" in texts
    assert "Synthetic fixture" in texts
