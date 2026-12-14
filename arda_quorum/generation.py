"""Generation profile for the gen15 FOEDUS admission runtime (derived from gen14 by
gen15/admission/witness-gen15/make_witness_gen15.py). The only place generation literals live."""
TARGET = 15
PRIOR = 12            # live ring0 selector after the signed gen12 boot restore (gen14 is not boot-persistent)
BOOT_GENERATION = 12  # generation of the signed boot deployment / ring0 restore receipt
ARTIFACTS = 574
ENTRIES = 137
STAGE_INPUT = "inputs/generation15-staging-request.json"
# Set to sha256 of the sealed g15-40 request before the runtime package is built; fails closed until then.
REVIEWED_REQUEST_SHA256 = "cd727e979787b87e729c58b640f9b3145b4f8463c972b3c3d3a6f6cfba60a124"
TARGET_OBJECT_SHA256 = "ca9aac7a64092d7555a4ca40d09df798b2c1824d463af14c8290fe4490e035fe"
CUTOVER_RECEIPT = "/run/arda/foedus-gen15-cutover.json"
CUTOVER_SCHEMA = "arda.foedus.gen15_cutover.v1"
GEN15_LINK_PINS = ("foedus_gen15_bprm_link", "foedus_gen15_file_open_link")
# Reviewed Python source closure (REVIEWED_SOURCE_FILES.json): the 26 gen14 reviewed-runtime files plus the gen15
# authority overlay (release_directory/arda_os/backend/services/arda_bpf_authority.py).
SOURCE_FILES = 27
