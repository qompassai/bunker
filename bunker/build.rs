//! Build script.
//!
//! We link against libnixstore to perform actions on the Nix Store.

fn main() {
    #[cfg(feature = "nix_store")]
    nix_store::build_bridge();
}

#[cfg(feature = "nix_store")]
mod nix_store {
    use cc::Build;
    use version_compare::Version;

    struct NixDependency {
        version: String,
    }

    impl NixDependency {
        fn detect() -> Self {
            let library = pkg_config::Config::new()
                .cargo_metadata(false)
                .atleast_version("2.4")
                .probe("nix-main")
                .expect("Failed to find nix-main >=2.4 through pkg-config");

            Self {
                version: library.version,
            }
        }

        fn at_least(&self, version: &str) -> bool {
            Version::from(&self.version).unwrap() >= Version::from(version).unwrap()
        }

        fn apply_version_flags(&self, build: &mut Build) {
            if self.at_least("2.20") {
                build.flag("-DBUNKER_NIX_2_20");
            }

            if self.at_least("2.28") {
                build.flag("-DBUNKER_NIX_2_28");
            }
        }

        fn emit_cargo_metadata(&self) {
            pkg_config::Config::new()
                .atleast_version("2.4")
                .probe("nix-store")
                .unwrap();

            pkg_config::Config::new()
                .atleast_version("2.4")
                .probe("nix-main")
                .unwrap();
        }
    }

    pub fn build_bridge() {
        let nix_dep = NixDependency::detect();
        let nix_2_28 = nix_dep.at_least("2.28");

        // Temporary workaround for issue in <https://github.com/NixOS/nix/pull/8484>,
        // needed only before Nix 2.28: the installed <nix/uds-remote-store.hh>
        // #includes a generated "uds-remote-store.md" that is not part of the
        // dev output, so the compiler is pointed at a stub below. The
        // temporary directory must live until the compile has run.
        let hacky_include = if nix_2_28 {
            None
        } else {
            let dir =
                tempfile::tempdir().expect("Failed to create temporary directory for workaround");
            std::fs::write(dir.path().join("uds-remote-store.md"), "\"\"").unwrap();
            Some(dir)
        };

        let mut build = cxx_build::bridge("src/nix_store/bindings/mod.rs");
        build
            .file("src/nix_store/bindings/nix.cpp")
            // Nix 2.28's headers require C++23 (as its pkg-config
            // Cflags state); earlier releases are built as C++20.
            .flag(if nix_2_28 { "-std=c++23" } else { "-std=c++2a" })
            .flag("-O2")
            // Nix's headers live under <includedir>/nix/..., so the
            // parent include dir goes on the search path; before
            // 2.28, `-include nix/config.h` below needs it too.
            .flag("-I")
            .flag(env!("NIX_INCLUDE_PATH"));

        if !nix_2_28 {
            build
                // Nix 2.28 removed <nix/config.h> from the installed
                // headers entirely; earlier releases need it
                // force-included because some of their headers rely
                // on its macros.
                .flag("-include")
                .flag("nix/config.h")
                .flag("-idirafter")
                .flag(hacky_include.as_ref().unwrap().path().to_str().unwrap())
                // In Nix 2.19+, nix/args/root.hh depends on being able to #include "args.hh" (which is in its parent directory), for some reason
                .flag("-I")
                .flag(concat!(env!("NIX_INCLUDE_PATH"), "/nix"));
        }

        nix_dep.apply_version_flags(&mut build);

        build.compile("nixbinding");

        println!("cargo:rerun-if-changed=src/nix_store/bindings");

        // the -l flags must be after -lnixbinding
        nix_dep.emit_cargo_metadata();
    }
}
