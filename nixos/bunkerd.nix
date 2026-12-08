{ config, lib, pkgs, ... }:

let
  cfg = config.services.bunkerd;
  format = pkgs.formats.toml { };

  hybridEnabled = cfg.signing.hybridKeyName != null;
  sphincsEnabled = cfg.signing.sphincsKeyName != null;
  baseSettings = {
    database.url = "sqlite:///var/lib/bunkerd/server.db?mode=rwc";
    storage = {
      type = "local";
      path = "/var/lib/bunkerd/storage";
    };
  };
  signingSettings = lib.recursiveUpdate
    (lib.optionalAttrs hybridEnabled {
      signing = {
        hybrid-key-name = cfg.signing.hybridKeyName;
        hybrid-secret-key-file = "/run/credentials/bunkerd.service/hybrid-secret-key";
      };
    })
    (lib.optionalAttrs sphincsEnabled {
      signing = {
        sphincs-key-name = cfg.signing.sphincsKeyName;
        sphincs-secret-key-file = "/run/credentials/bunkerd.service/sphincs-secret-key";
      };
    });
  fullSettings = lib.recursiveUpdate
    (lib.recursiveUpdate baseSettings cfg.settings)
    (lib.recursiveUpdate signingSettings
      (lib.optionalAttrs (cfg.signing.cacheKeysDir != null) {
        signing.cache-keys-dir = toString cfg.signing.cacheKeysDir;
      }));
in
{
  options.services.bunkerd = {
    enable = lib.mkEnableOption "the Bunker binary cache server";

    package = lib.mkPackageOption pkgs "bunker-server" { };

    environmentFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        Environment file holding the JWT secret
        (BUNKER_SERVER_TOKEN_ED25519_SECRET_BASE64). Required when
        enabled, and must not be a Nix store path.
      '';
    };

    user = lib.mkOption {
      type = lib.types.str;
      default = "bunkerd";
      description = "The group under which bunker runs.";
    };

    group = lib.mkOption {
      type = lib.types.str;
      default = "bunkerd";
      description = "The user under which bunker runs.";
    };

    settings = lib.mkOption {
      type = format.type;
      default = { };
      description = "Contents of the bunkerd TOML configuration file.";
    };

    signing.hybridKeyName = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Name of the hybrid signing key, if hybrid signing is enabled.";
    };

    signing.hybridSecretKeyFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "Path to the hybrid secret key file (loaded as a systemd credential).";
    };

    signing.sphincsKeyName = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Name of the SPHINCS+ (SLH-DSA) signing key, if SPHINCS+ signing is enabled.";
    };

    signing.sphincsSecretKeyFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "Path to the SPHINCS+ secret key file (loaded as a systemd credential).";
    };

    signing.cacheKeysDir = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "Directory holding per-cache classical key files (0600) for file custody.";
    };

    configFile = lib.mkOption {
      type = lib.types.path;
      default = format.generate "server.toml" fullSettings;
      description = "The generated configuration file to run with.";
    };

    mode = lib.mkOption {
      type = lib.types.enum [ "monolithic" "api-server" "garbage-collector" ];
      default = "monolithic";
      description = "The server mode to run bunkerd in.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.environmentFile != null;
        message = "services.bunkerd.environmentFile must be set when bunkerd is enabled.";
      }
      {
        assertion = cfg.environmentFile == null
          || !lib.hasPrefix builtins.storeDir (toString cfg.environmentFile);
        message = "services.bunkerd.environmentFile must not be a Nix store path.";
      }
      {
        assertion = (cfg.signing.hybridKeyName == null)
          == (cfg.signing.hybridSecretKeyFile == null);
        message = "services.bunkerd.signing.hybridKeyName and hybridSecretKeyFile must be set together.";
      }
      {
        assertion = cfg.signing.hybridSecretKeyFile == null
          || !lib.hasPrefix builtins.storeDir (toString cfg.signing.hybridSecretKeyFile);
        message = "services.bunkerd.signing.hybridSecretKeyFile must not be a Nix store path.";
      }
      {
        assertion = (cfg.signing.sphincsKeyName == null)
          == (cfg.signing.sphincsSecretKeyFile == null);
        message = "services.bunkerd.signing.sphincsKeyName and sphincsSecretKeyFile must be set together.";
      }
      {
        assertion = cfg.signing.sphincsSecretKeyFile == null
          || !lib.hasPrefix builtins.storeDir (toString cfg.signing.sphincsSecretKeyFile);
        message = "services.bunkerd.signing.sphincsSecretKeyFile must not be a Nix store path.";
      }
    ];

    systemd.services.bunkerd = {
      description = "Bunker binary cache server";
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      serviceConfig = {
        ExecStart = "${lib.getExe' cfg.package "bunkerd"} -f ${cfg.configFile} --mode ${cfg.mode}";
        EnvironmentFile = cfg.environmentFile;
        StateDirectory = "bunkerd";
        WorkingDirectory = "/var/lib/bunkerd";
        DynamicUser = true;
        Restart = "on-failure";
        UMask = "0077";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        RestrictAddressFamilies = [ "AF_INET" "AF_INET6" "AF_UNIX" ];
        LoadCredential = (lib.optional hybridEnabled
          "hybrid-secret-key:${toString cfg.signing.hybridSecretKeyFile}")
          ++ (lib.optional sphincsEnabled
            "sphincs-secret-key:${toString cfg.signing.sphincsSecretKeyFile}");
      };
    };
  };
}
