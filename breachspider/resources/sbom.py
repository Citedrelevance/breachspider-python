"""SBOM input: ``POST /api/v1/assets/correlate-sbom`` and ``POST /api/v1/assets/sbom-to-assets``.

Send a CycloneDX (JSON 1.2 to 1.6) or SPDX (JSON 2.2 / 2.3, JSON-LD 3.0) document as it is. Each unique component
(vendor, product, version) is checked like a device in ``correlate-cves``; each result lists the SBOM components it
covers. Nothing is stored server-side.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, Iterator, List, Optional, Union

from . import _Resource
from .correlate import MAX_ASSETS_PER_CALL, _device_timeout, _options
from ..models import CorrelateResponse, SbomConversion, SbomCorrelateResponse

PATH = "/api/v1/assets/correlate-sbom"
CONVERT_PATH = "/api/v1/assets/sbom-to-assets"

SbomInput = Union[Dict[str, Any], str, bytes, "os.PathLike[str]"]


def load_sbom(sbom: SbomInput) -> Dict[str, Any]:
    """A dict is used as is; a path, JSON text or bytes is parsed. XML and SPDX tag-value are not read by the API:
    convert them to JSON first."""
    if isinstance(sbom, dict):
        return sbom
    if isinstance(sbom, bytes):
        sbom = sbom.decode("utf-8")
    if isinstance(sbom, os.PathLike) or (isinstance(sbom, str) and not sbom.lstrip().startswith(("{", "<"))
                                          and os.path.exists(sbom)):
        with open(sbom, encoding="utf-8") as f:
            sbom = f.read()
    if isinstance(sbom, str):
        text = sbom.lstrip()
        if text.startswith("<") or text.upper().startswith("SPDXVERSION:"):
            raise ValueError("XML and SPDX tag-value SBOMs are not read: convert to CycloneDX JSON or SPDX JSON first.")
        doc = json.loads(text)
        if not isinstance(doc, dict):
            raise ValueError("An SBOM must be a JSON object.")
        return doc
    raise TypeError("sbom must be a dict, a file path, JSON text or bytes")


class Sbom(_Resource):
    """``client.sbom``"""

    def correlate(
        self,
        sbom: SbomInput,
        *,
        min_confidence: Optional[str] = None,
        include_capec: Optional[bool] = None,
        sort: Optional[str] = None,
        confirmed_only: Optional[bool] = None,
        known_exploited_only: Optional[bool] = None,
        fix_available_only: Optional[bool] = None,
        cve_page: Optional[int] = None,
        cve_page_size: Optional[int] = None,
    ) -> SbomCorrelateResponse:
        """Check every unique component of an SBOM, within your plan's per-request limit (free trial 25, Developer 25,
        Professional 100, Business and integration testing 200 unique components; at most 200). Each unique
        component is one device check. For larger SBOMs use :meth:`correlate_all` or :meth:`to_assets` with batch jobs.

        ``sbom``: a dict, a file path, or JSON text / bytes. Options are those of ``client.correlate.correlate()``.
        Each result carries ``sbom_components`` (the SBOM entries it covers); ``response.sbom`` summarizes the document
        (format, version, counts, skipped components with a reason)."""
        body: Dict[str, Any] = {"sbom": load_sbom(sbom)}
        opts = _options(min_confidence=min_confidence, include_capec=include_capec, sort=sort,
                        confirmed_only=confirmed_only, known_exploited_only=known_exploited_only,
                        fix_available_only=fix_available_only, cve_page=cve_page, cve_page_size=cve_page_size)
        if opts:
            body["options"] = opts
        return SbomCorrelateResponse.from_dict(
            self._client.request("POST", PATH, json=body, timeout=_device_timeout(self._client)))

    def to_assets(self, sbom: SbomInput) -> SbomConversion:
        """Read an SBOM into asset records without checking them: no device checks are used. Send
        ``conversion.assets`` to ``client.correlate.correlate()`` (in groups within your plan limit) or to
        ``client.batches.submit()``; ``conversion.components`` maps each asset_id back to the SBOM entries."""
        body = self._client.request("POST", CONVERT_PATH, json={"sbom": load_sbom(sbom)},
                                    timeout=_device_timeout(self._client))
        return SbomConversion.from_dict(body)

    def iter_correlate(self, sbom: SbomInput, *, chunk_size: int = 25, **options: Any) -> Iterator[CorrelateResponse]:
        """For SBOMs over your plan's per-request limit: read the SBOM once (:meth:`to_assets`, free), then check the
        unique components ``chunk_size`` at a time with ``correlate-cves``, yielding each response. Set ``chunk_size``
        to your plan's limit (25 trial / Developer, 100 Professional, 200 Business and integration testing).
        Each result's ``sbom_components`` is filled in from the conversion."""
        if not 1 <= chunk_size <= MAX_ASSETS_PER_CALL:
            raise ValueError(f"chunk_size must be between 1 and {MAX_ASSETS_PER_CALL}")
        conv = self.to_assets(sbom)
        by_asset: Dict[str, List[Dict[str, Any]]] = {}
        for c in conv.components:
            by_asset.setdefault(c.get("asset_id"), []).append(c)
        for i in range(0, len(conv.assets), chunk_size):
            resp = self._client.correlate.correlate(conv.assets[i:i + chunk_size], **options)
            for r in resp.results:
                r.raw["sbom_components"] = by_asset.get(r.asset_id, [])
            yield resp

    def correlate_all(self, sbom: SbomInput, *, chunk_size: int = 25, **options: Any) -> List[CorrelateResponse]:
        """:meth:`iter_correlate` as a list."""
        return list(self.iter_correlate(sbom, chunk_size=chunk_size, **options))
