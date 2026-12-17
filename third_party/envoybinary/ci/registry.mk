# Where images go is policy, not a build input, so it lives outside the tag
# hash: a copy of this dir in another repo can push elsewhere and still get the
# same tag for the same Envoy.
ENVOYBINARY_REGISTRIES ?= quay.io/calico docker.io/calico
DEV_REGISTRIES = $(ENVOYBINARY_REGISTRIES)

# Exact matches, not prefixes, so a look-alike org can't slip through.
ENVOYBINARY_ALLOWED_REGISTRIES = quay.io/calico docker.io/calico
ENVOYBINARY_BAD_REGISTRIES = $(strip $(filter-out $(ENVOYBINARY_ALLOWED_REGISTRIES),$(DEV_REGISTRIES)))
ENVOYBINARY_REGISTRY_ERROR = envoybinary may only push to $(ENVOYBINARY_ALLOWED_REGISTRIES), not "$(ENVOYBINARY_BAD_REGISTRIES)"

# Also checked at parse time, so a bad target fails before hours of build.
ifneq ($(filter cd push-manifest,$(MAKECMDGOALS)),)
ifneq ($(ENVOYBINARY_BAD_REGISTRIES),)
$(error $(ENVOYBINARY_REGISTRY_ERROR))
endif
endif

.PHONY: validate-envoybinary-registries
validate-envoybinary-registries:
	$(if $(ENVOYBINARY_BAD_REGISTRIES),$(error $(ENVOYBINARY_REGISTRY_ERROR)))

cd push-manifest: validate-envoybinary-registries
