"""Generation profile for the gen20 release ceremony admission runtime."""
TARGET = 20
PRIOR = 19            # live ring0 selector under GEN19
BOOT_GENERATION = 19  # generation of the live booted GEN19 deployment
ARTIFACTS = 573
ENTRIES = 153
STAGE_INPUT = "inputs/generation20-staging-request.json"
REVIEWED_REQUEST_SHA256 = "d911b3c2de710cb388359579ec650eb04019ef1fbfdfd037f2d189f4f1f81460"
TARGET_OBJECT_SHA256 = "aa47f4d19bb9092894a56e76d70322a2afd4c860378e0627e4e5c0db25ce4dd0"
# Reviewed Python source closure (REVIEWED_SOURCE_FILES.json): 27 files matching gen16-boot-r1 artifacts.
SOURCE_FILES = 27
