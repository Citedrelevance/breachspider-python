"""SBOM input (client.sbom): request shape, file and text loading, response models (recorded responses, no live calls).

Fixtures v1_correlate_sbom.json and v1_sbom_to_assets.json were recorded from the API with the sample SBOM in
tests/fixtures/sample_sbom_cdx.json (a CycloneDX 1.5 gateway image: Moxa firmware, OpenSSL by CPE, BusyBox).
"""

import json
from pathlib import Path

import pytest
import responses

import breachspider
from breachspider import exceptions as exc
from breachspider.resources.sbom import load_sbom

FIX = Path(__file__).parent / "fixtures"
URL = "https://breachspider.com/api/v1/assets/correlate-sbom"
CONVERT = "https://breachspider.com/api/v1/assets/sbom-to-assets"
CORRELATE = "https://breachspider.com/api/v1/assets/correlate-cves"
SAMPLE = FIX / "sample_sbom_cdx.json"


def rec(name):
    return json.loads((FIX / f"{name}.json").read_text())


def test_load_sbom_accepts_dict_path_text_bytes(tmp_path):
    doc = json.loads(SAMPLE.read_text())
    assert load_sbom(doc) is doc
    assert load_sbom(str(SAMPLE)) == doc
    assert load_sbom(SAMPLE) == doc
    assert load_sbom(SAMPLE.read_text()) == doc
    assert load_sbom(SAMPLE.read_bytes()) == doc


@pytest.mark.parametrize("bad", ["<bom xmlns='http://cyclonedx.org/schema/bom/1.5'/>", "SPDXVersion: SPDX-2.3\nDataLicense: CC0-1.0"])
def test_load_sbom_refuses_xml_and_tag_value(bad):
    with pytest.raises(ValueError, match="JSON"):
        load_sbom(bad)


def test_load_sbom_refuses_json_array():
    with pytest.raises(ValueError):
        load_sbom("[1, 2]")


@responses.activate
def test_correlate_sends_sbom_and_parses_results(client):
    r = rec("v1_correlate_sbom")
    responses.add(responses.POST, URL, json=r["response"], status=r["status"])
    resp = client.sbom.correlate(SAMPLE)
    sent = json.loads(responses.calls[0].request.body)
    assert sent == {"sbom": json.loads(SAMPLE.read_text())}         # no options: the API's defaults apply
    assert isinstance(resp, breachspider.SbomCorrelateResponse)
    assert resp.sbom["format"] == "CycloneDX" and resp.sbom["spec_version"] == "1.5"
    assert resp.sbom["unique_assets"] == len(resp.results)
    for res in resp.results:
        assert res.sbom_components, res.asset_id                     # every result names the SBOM entries it covers
        assert all(c["asset_id"] == res.asset_id for c in res.sbom_components)
    assert [s["reason"] for s in resp.skipped] == ["TYPE_NOT_ASSESSED"]   # the startup.cfg file entry
    assert resp.request_id


@responses.activate
def test_correlate_passes_options(client):
    r = rec("v1_correlate_sbom")
    responses.add(responses.POST, URL, json=r["response"], status=r["status"])
    client.sbom.correlate(SAMPLE, sort="exploit", known_exploited_only=True, cve_page_size=5)
    sent = json.loads(responses.calls[0].request.body)
    assert sent["options"] == {"sort": "exploit", "known_exploited_only": True, "cve_page_size": 5}


@responses.activate
def test_to_assets_parses_conversion(client):
    r = rec("v1_sbom_to_assets")
    responses.add(responses.POST, CONVERT, json=r["response"], status=r["status"])
    conv = client.sbom.to_assets(SAMPLE)
    assert isinstance(conv, breachspider.SbomConversion)
    assert conv.unique_assets == len(conv.assets) > 0
    assert conv.components_total == conv.components_mapped + conv.components_skipped
    ids = {a["asset_id"] for a in conv.assets}
    assert {c["asset_id"] for c in conv.components if c.get("asset_id")} <= ids
    assert all({"vendor", "product"} <= set(a) for a in conv.assets)


@responses.activate
def test_iter_correlate_chunks_and_fills_components(client):
    conv = rec("v1_sbom_to_assets")
    responses.add(responses.POST, CONVERT, json=conv["response"], status=conv["status"])
    assets = conv["response"]["data"]["assets"]

    def reply(request):
        body = json.loads(request.body)
        results = [{"asset_id": a["asset_id"], "resolution": {"status": "resolved"}, "cves": []} for a in body["assets"]]
        return 200, {}, json.dumps({"api": {"request_id": "bs-req-test"}, "data": {"results": results}})

    responses.add_callback(responses.POST, CORRELATE, callback=reply)
    out = client.sbom.correlate_all(SAMPLE, chunk_size=2)
    calls = [c for c in responses.calls if c.request.url == CORRELATE]
    assert len(calls) == (len(assets) + 1) // 2
    assert all(len(json.loads(c.request.body)["assets"]) <= 2 for c in calls)
    got = [r for resp in out for r in resp.results]
    assert [r.asset_id for r in got] == [a["asset_id"] for a in assets]
    assert all(r.sbom_components for r in got)


def test_iter_correlate_rejects_bad_chunk(client):
    with pytest.raises(ValueError):
        list(client.sbom.iter_correlate(SAMPLE, chunk_size=0))
    with pytest.raises(ValueError):
        list(client.sbom.iter_correlate(SAMPLE, chunk_size=201))


@responses.activate
def test_too_large_raises(client):
    body = {"api": {"request_id": "bs-req-test"},
            "error": {"code": "SBOM_TOO_LARGE", "message": "The SBOM has 904 unique components; this endpoint checks up to 200.",
                      "retryable": False, "action": "reduce_batch"}}
    responses.add(responses.POST, URL, json=body, status=413)
    with pytest.raises(exc.BreachSpiderError) as e:
        client.sbom.correlate({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []})
    assert e.value.status_code == 413


def test_fix_plan_not_computed_is_known():
    assert "Linux kernel" in breachspider.describe_warning("FIX_PLAN_NOT_COMPUTED")


def test_plain_result_has_no_sbom_components():
    from breachspider.models import CorrelateResult
    assert CorrelateResult.from_dict({"asset_id": "a", "resolution": {"status": "resolved"}}).sbom_components == []
