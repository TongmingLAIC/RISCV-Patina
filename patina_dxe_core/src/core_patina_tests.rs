//! DXE Core Patina Tests
//!
//! Patina Tests for the DXE Core.
//!
//! ## License
//!
//! Copyright (c) Microsoft Corporation.
//!
//! SPDX-License-Identifier: Apache-2.0
//!

// These tests require the installed four-level patina_paging self-map and real permission changes.
// The current RV64 adaptation owns Sv39 tables but has no four-level self-map observer.
// Enable these tests only with a validated backend and observer for their contract.
// Keep unavailable tests visible in TEST_CASES without treating them as successful executions.
#[cfg(any(test, not(any(target_arch = "x86_64", target_arch = "aarch64"))))]
macro_rules! paging_test_unavailable {
    ($(#[$attribute:meta])* $name:ident) => {
        #[patina_test::patina_test]
        #[skip]
        $(#[$attribute])*
        fn $name() -> patina_test::error::Result {
            Err("Paging test unavailable: requires an owned paging backend, self-map observer and TLB invalidation")
        }
    };
}

mod allocator_tests;
mod audit_tests;
mod mp_services_tests;
mod stability_tests;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod test_support;

#[cfg(test)]
mod tests {
    paging_test_unavailable!(unavailable_paging_fixture);

    #[test]
    fn unavailable_paging_test_cannot_report_success() {
        assert!(unavailable_paging_fixture().is_err());
    }

    #[test]
    fn unavailable_paging_registration_is_never_scheduled() {
        // With test-runner disabled no functions are registered at all. The test-runner-enabled
        // regression also exercises the actual macro-generated fixture and its skip flag.
        let cases = patina_test::__private_api::test_cases();
        if !cases.is_empty() {
            let fixture = cases.iter().find(|case| case.name.ends_with("::unavailable_paging_fixture")).unwrap();
            assert!(fixture.skip);
            assert!(!fixture.should_run(&[]));
            let mut storage = patina::component::Storage::new();
            assert!((fixture.func)(&mut storage).is_err());
        }
    }

    #[test]
    fn paging_tests_keep_their_registration_contract() {
        use patina_test::__private_api::{TestTrigger, test_cases};

        let cases = test_cases();
        // No tests are registered when the opt-in test-runner feature is disabled.
        if cases.is_empty() {
            return;
        }
        let names = [
            "page_table_tests_2mb_split",
            "page_table_tests_1gb_split",
            "page_table_tests_2mb_unmap",
            "page_table_tests_1gb_unmap_2mb_remap",
            "page_table_tests_1gb_unmap_4kb_remap",
            "fully_freed_pool_page_is_unmapped",
            "unused_pool_memory_is_unmapped",
        ];
        for name in names {
            let matches: alloc::vec::Vec<_> = cases.iter().filter(|case| case.name.ends_with(name)).collect();
            assert_eq!(matches.len(), 1, "Missing or duplicate registration: {name}");
            let case = matches.first().unwrap();
            let unavailable = !cfg!(any(target_arch = "x86_64", target_arch = "aarch64"));
            assert_eq!(case.skip, unavailable, "Unexpected skip state: {name}");
            assert_eq!(case.should_run(&[]), !unavailable);
            if name.starts_with("page_table_tests_") {
                assert_eq!(case.triggers, &[TestTrigger::Timer(3_000_000)]);
            } else if name == "fully_freed_pool_page_is_unmapped" {
                assert_eq!(case.triggers, &[TestTrigger::Manual]);
            } else {
                assert_eq!(
                    case.triggers,
                    &[TestTrigger::Event(patina::BinaryGuid(patina::standard::efi::EVENT_GROUP_READY_TO_BOOT))]
                );
            }
        }
    }
}
