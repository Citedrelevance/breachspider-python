"""Warning codes correlate-cves can return, with a one-line meaning (the codes documented in the API
field reference). The API may add codes at any time: unknown codes are kept on results
unchanged, and describe_warning() returns None for them. Never treat a missing description as an error."""
from typing import Optional

WARNING_CODES = {
    'NO_VERSION_SUPPLIED': 'No version was sent; every CVE is PRODUCT_WIDE.',
    'FIX_PLAN_NOT_COMPUTED': 'The product has a very long vulnerability history (for example the Linux kernel), so fix_plan (the single upgrade that clears the most CVEs) was not computed; each CVE still lists its own fix.',
    'VERSION_NOT_USED_FOR_RESOLUTION': 'A version was sent but has no numeric form the resolver can use (for example R3.02.10); it was not used to identify the product and is still used for CVE matching.',
    'VERSION_FROM_FIRMWARE': 'No version; firmware_version was used for matching.',
    'PRODUCT_WIDE_MATCH': 'At least one CVE applies with no version bound.',
    'NO_CPE_DATA': 'No CVE data behind the resolved product; result undetermined.',
    'NO_MATCHING_RANGE': 'The product has affected-range data but none contains this version (structured sources only).',
    'PRODUCT_UNRESOLVED': 'The product could not be identified, so no correlation ran; undetermined, not clean.',
    'MODEL_NOT_SPECIFIED': 'Resolved to a model family; send a specific model for a complete result.',
    'NEEDS_REVIEW': 'Below min_confidence, or no data: do not read as clean.',
    'FIRMWARE_UNPARSEABLE': 'The version is not comparable; treated as absent.',
    'VERSION_SUFFIX_APPROXIMATE': 'Version has letters or brackets; ordering approximate.',
    'VERSION_SUFFIX_IGNORED': 'A space-separated suffix was dropped.',
    'AMBIGUOUS_RESOLUTION': 'Several close candidates; see candidates[].',
    'GENERIC_FAMILY_NAME': 'The product is a generic family name; candidates are offered.',
    'CANONICAL_SELECTED': 'Close candidates were variants of the exact-name product; that product was chosen.',
    'VENDOR_ALIAS_APPLIED': 'Vendor spelling mapped to its canonical name.',
    'VENDOR_RESOLVED_PRODUCT_NOT_FOUND': 'Vendor recognised, product not found.',
    'SKU_MAP_APPLIED': 'A curated model or order-code pattern was used.',
    'SKU_MAP_DISAMBIGUATED': 'A curated model or order-code pattern chose between candidates.',
    'SERIES_SUFFIX_DISAMBIGUATED': 'A catalog-number series suffix picked the product.',
    'LEADING_TOKEN_RESOLVED': "Resolved via the model's leading identifier.",
    'PART_NUMBER_RESOLVED': 'The product text did not resolve; the submitted part_number identified the product.',
    'BARE_NUMBER_MODEL': 'The model is only a short number; candidates are offered, nothing is resolved.',
    'WINDOWS_DISAMBIGUATED': 'Windows release chosen from the name or build.',
    'OS_BUILD_RELEASE_UNCERTAIN': 'Windows release mapping from the build is not fully certain.',
    'WINDOWS_RELEASE_TOKEN_NOT_COMPARED': 'A Windows release label was sent where ranges are OS builds; not compared.',
    'WINDOWS_RELEASE_PARTIAL': 'Only part of the Windows release could be compared.',
}


def describe_warning(code: str) -> Optional[str]:
    """One-line meaning of a known warning code, or None for a code this SDK version does not know yet."""
    return WARNING_CODES.get(code)
