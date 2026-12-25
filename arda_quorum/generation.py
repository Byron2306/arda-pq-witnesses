"""Generation profile for the gen19 ACTUS SOVEREIGNUS admission runtime. The only place generation literals live."""
TARGET = 19
PRIOR = 18            # live ring0 selector under GEN18
BOOT_GENERATION = 18  # generation of the live booted GEN18 deployment
ARTIFACTS = 573
ENTRIES = 144
STAGE_INPUT = "inputs/generation19-staging-request.json"
REVIEWED_REQUEST_SHA256 = "bfea8bfc2ec888d405ff241857916c66fdd39cac482fbd40e617f563ea83403f"
TARGET_OBJECT_SHA256 = "aa47f4d19bb9092894a56e76d70322a2afd4c860378e0627e4e5c0db25ce4dd0"
# Reviewed Python source closure (REVIEWED_SOURCE_FILES.json): 27 files matching gen16-boot-r1 artifacts.
SOURCE_FILES = 27
