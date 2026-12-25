"""Generation profile for the gen18 FOEDUS admission runtime. The only place generation literals live."""
TARGET = 18
PRIOR = 16            # live ring0 selector after the signed gen16/gen17-foedus-r1 restore
BOOT_GENERATION = 16  # generation of the live booted deployment (bdfa8f79...) / ring0 restore receipt
ARTIFACTS = 573
ENTRIES = 141
STAGE_INPUT = "inputs/generation18-staging-request.json"
REVIEWED_REQUEST_SHA256 = "d33d577db9f9cc3cee6a7b8ee285f9522676be3d2149ba80e695470f2c494790"
TARGET_OBJECT_SHA256 = "aa47f4d19bb9092894a56e76d70322a2afd4c860378e0627e4e5c0db25ce4dd0"
# Reviewed Python source closure (REVIEWED_SOURCE_FILES.json): 27 files matching gen16-boot-r1 artifacts.
SOURCE_FILES = 27
