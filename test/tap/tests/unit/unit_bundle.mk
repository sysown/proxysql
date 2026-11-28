# Build one runnable TAP suite from compatible unit cases.
UNIT_BUNDLE_DIR := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
unit_test_symbol = unit_test_$(subst -,_,$(1))
unit_bundle_quote = '$(subst ','"'"',$(1))'

.PHONY: unit-bundle-force
unit-bundle-force:

# These flags can change without touching any source or Makefile.
$(ODIR)/unit-bundles/build-flags: unit-bundle-force
	@mkdir -p $(@D)
	@printf '%s\n' $(call unit_bundle_quote,$(CXX) $(OPT) $(IDIRS)) > $@.tmp
	@if cmp -s $@.tmp $@; then rm -f $@.tmp; else mv -f $@.tmp $@; fi

# $(call unit_bundle,name,tests,link prerequisites,link arguments,test flags)
# Only group tests with compatible link and compile settings. Keep tests with
# link-time mocks or process-wide overrides separate.
define unit_bundle
ifneq ($(strip $(2)),)
$(1): $(addprefix $(ODIR)/unit-bundles/,$(addsuffix .o,$(2))) \
		$(ODIR)/unit-bundles/$(1).registry.o $(3) $(UNIT_BUNDLE_DIR)/unit_bundle.mk
	$$(CXX) $$(filter %.o,$$(filter-out $(3),$$^)) $$(OPT) $(4) -o $$@.tmp
	mv -f $$@.tmp $$@

$(ODIR)/unit-bundles/$(1).registry.cpp: unit-bundle-force
	@mkdir -p $$(@D)
	@{ \
		printf '%s\n' '#include "unit_bundle.h"'; \
		$(foreach test,$(2),printf '%s\n' 'int $(call unit_test_symbol,$(test))(int, char**);';) \
		printf '%s\n' 'int main(int argc, char** argv) {' '    const UnitBundleCase cases[] = {'; \
		$(foreach test,$(2),printf '%s\n' '        {"$(test)", $(call unit_test_symbol,$(test))},';) \
		printf '%s\n' '    };' '    return run_unit_bundle(cases, argc, argv);' '}'; \
	} > $$@.tmp
	@if cmp -s $$@.tmp $$@; then rm -f $$@.tmp; else mv -f $$@.tmp $$@; fi

$(ODIR)/unit-bundles/$(1).registry.o: $(ODIR)/unit-bundles/$(1).registry.cpp $(UNIT_BUNDLE_DIR)/unit_bundle.h $(ODIR)/unit-bundles/build-flags
	$$(CXX) -I$(UNIT_BUNDLE_DIR) $$(OPT) -c $$< -o $$@

# Keep suite-specific compile flags in a separate stamp so changing them
# only rebuilds the affected cases.
$(ODIR)/unit-bundles/$(1).case-flags: unit-bundle-force
	@mkdir -p $$(@D)
	@printf '%s\n' $(call unit_bundle_quote,$(5)) > $$@.tmp
	@if cmp -s $$@.tmp $$@; then rm -f $$@.tmp; else mv -f $$@.tmp $$@; fi

$(foreach test,$(2),$(eval $(call unit_bundle_case,$(test),$(5),$(1))))
endif
endef

define unit_bundle_case
$(ODIR)/unit-bundles/$(1).cpp: $(1).cpp $(filter-out %.d,$(MAKEFILE_LIST))
	@mkdir -p $$(@D)
	@printf '%s\n' '#include "unit_bundle.h"' \
		'#define main $(call unit_test_symbol,$(1))_main' '#include "$(abspath $(1).cpp)"' '#undef main' \
		'int $(call unit_test_symbol,$(1))(int argc, char** argv) {' \
		'    return run_unit_case($(call unit_test_symbol,$(1))_main, argc, argv);' '}' > $$@

$(ODIR)/unit-bundles/$(1).o: $(ODIR)/unit-bundles/$(1).cpp $(UNIT_BUNDLE_DIR)/unit_bundle.h \
		$(ODIR)/unit-bundles/build-flags $(ODIR)/unit-bundles/$(3).case-flags
	$$(CXX) -I$(UNIT_BUNDLE_DIR) $$(IDIRS) $(2) $$(OPT) -Werror=return-type -MMD -MP -c $$< -o $$@
endef

-include $(wildcard $(ODIR)/unit-bundles/*.d)
