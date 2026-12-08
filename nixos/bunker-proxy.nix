{ config, lib, pkgs, ... }:

let
  cfg = config.services.bunker-proxy;
  acmeDir =
    if cfg.useACMEHost != null
    then config.security.acme.certs.${cfg.useACMEHost}.directory
    else null;
  certFile = if cfg.useACMEHost != null then "${acmeDir}/fullchain.pem" else cfg.certificateFile;
  keyFile = if cfg.useACMEHost != null then "${acmeDir}/key.pem" else cfg.keyFile;
in
{
  options.services.bunker-proxy = {
    enable = lib.mkEnableOption "the Bunker TLS proxy";

    package = lib.mkPackageOption pkgs "bunker-proxy" { };

    certificateFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "TLS certificate file (PEM). Mutually exclusive with useACMEHost.";
    };

    keyFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "TLS private key file (PEM). Mutually exclusive with useACMEHost.";
    };

    listen = lib.mkOption {
      type = lib.types.str;
      default = "[::]:4430";
      description = "Listen address.";
    };

    rateLimitBurst = lib.mkOption {
      type = lib.types.ints.positive;
      default = 200;
      description = "Per-IP rate limit burst size.";
    };

    rateLimitRps = lib.mkOption {
      type = lib.types.ints.positive;
      default = 100;
      description = "Per-IP rate limit refill rate (requests per second).";
    };

    upstream = lib.mkOption {
      type = lib.types.str;
      default = "127.0.0.1:8080";
      description = "Upstream bunkerd address.";
    };

    useACMEHost = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Use certificates from the named ACME host instead of certificateFile/keyFile.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = (cfg.certificateFile == null) == (cfg.keyFile == null);
        message = "services.bunker-proxy.certificateFile and keyFile must be set together.";
      }
      {
        assertion = (cfg.useACMEHost != null) != (cfg.certificateFile != null);
        message = "Exactly one of services.bunker-proxy.useACMEHost and certificateFile/keyFile must be set.";
      }
      {
        assertion = cfg.certificateFile == null
          || !lib.hasPrefix builtins.storeDir (toString cfg.certificateFile);
        message = "services.bunker-proxy.certificateFile must not be a Nix store path.";
      }
      {
        assertion = cfg.keyFile == null
          || !lib.hasPrefix builtins.storeDir (toString cfg.keyFile);
        message = "services.bunker-proxy.keyFile must not be a Nix store path.";
      }
    ];

    systemd.services.bunker-proxy = {
      description = "Bunker TLS proxy";
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      environment = {
        BUNKER_PROXY_RATE_LIMIT_BURST = toString cfg.rateLimitBurst;
        BUNKER_PROXY_RATE_LIMIT_RPS = toString cfg.rateLimitRps;
      };
      serviceConfig = {
        ExecStart = "${lib.getExe' cfg.package "bunker-proxy"} --listen ${cfg.listen} --tls-cert ${toString certFile} --tls-key ${toString keyFile} --upstream ${cfg.upstream}";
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
        AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
        CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
      };
    };
  };
}
