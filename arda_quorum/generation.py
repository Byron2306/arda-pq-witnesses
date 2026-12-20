"""Generation profile for the gen16 FOEDUS admission runtime (derived from gen14 by
gen16/admission/witness-gen16/make_witness_gen16.py). The only place generation literals live."""
TARGET = 16
PRIOR = 15            # live ring0 selector after the signed gen15-boot-r1 restore
BOOT_GENERATION = 15  # generation of the signed boot deployment (22403d6a...) / ring0 restore receipt
ARTIFACTS = 574
ENTRIES = 137
STAGE_INPUT = "inputs/generation16-staging-request.json"
# Set to sha256 of the sealed g16-40 request before the runtime package is built; fails closed until then.
REVIEWED_REQUEST_SHA256 = "d6ce2bf1786b7e1661cd78abdb7cc5e9ca7b4c6be37ed2c58defcf6f1b908a98"
TARGET_OBJECT_SHA256 = "ca9aac7a64092d7555a4ca40d09df798b2c1824d463af14c8290fe4490e035fe"
# Reviewed Python source closure (REVIEWED_SOURCE_FILES.json): 26 gen14 reviewed-runtime files + gen15 authority overlay.
SOURCE_FILES = 27
