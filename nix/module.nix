{ self }:
{ config, lib, pkgs, ... }:

let
  cfg = config.services.veco;
  tomlFormat = pkgs.formats.toml { };

  configToml = tomlFormat.generate "veco-config.toml" (
    lib.recursiveUpdate {
      repos_dir = cfg.reposDir;
      state_dir = cfg.stateDir;
      domain = cfg.domain;
      default_branch = cfg.defaultBranch;
      private_by_default = cfg.privateByDefault;
      trash_retention_days = cfg.trashRetentionDays;

      server = {
        http_addr = cfg.httpAddr;
        unix_socket = cfg.unixSocket;
        ssh_addr = cfg.sshAddr;
        ssh_user = cfg.sshUser;
        ssh_host_key = "${cfg.stateDir}/ssh_host_ed25519_key";
        max_upload_bytes = cfg.maxUploadBytes;
        git_http_timeout_secs = cfg.gitHttpTimeoutSecs;
        push_to_create = cfg.pushToCreate;
        rate_limit_rpm = cfg.rateLimitRpm;
        auth_max_failures_per_min = cfg.authMaxFailuresPerMin;
      };

      auth = {
        external_login = cfg.auth.externalLogin;
        admin_group = cfg.auth.adminGroup;
        trusted_unix_socket = cfg.auth.trustedUnixSocket;
      } // lib.optionalAttrs (cfg.auth.kanidmUrl != null) {
        kanidm_url = cfg.auth.kanidmUrl;
      };

      radicle = {
        enabled = cfg.radicle.enable;
        rad_home = cfg.radicle.home;
        default_seeds = cfg.radicle.defaultSeeds;
      };

      mirror = {
        enabled = cfg.mirror.enable;
        interval_secs = cfg.mirror.intervalSecs;
        github_port_443 = cfg.mirror.githubPort443;
        allow_private_push = cfg.mirror.allowPrivatePush;
      } // lib.optionalAttrs (cfg.mirror.sshAuthSock != null) {
        ssh_auth_sock = cfg.mirror.sshAuthSock;
      };

      ci =
        lib.optionalAttrs (cfg.ci.castUrl != null) {
          cast_url = cfg.ci.castUrl;
        }
        // lib.optionalAttrs (cfg.ci.murosUrl != null) {
          muros_url = cfg.ci.murosUrl;
        }
        // lib.optionalAttrs (cfg.ci.bankUrl != null) {
          bank_url = cfg.ci.bankUrl;
        };

      maint = {
        gc_interval_hours = cfg.maint.gcIntervalHours;
        trash_prune_interval_hours = cfg.maint.trashPruneIntervalHours;
      };
    } cfg.extraSettings
  );
in
{
  options.services.veco = {
    enable = lib.mkEnableOption "veco unified Git, Radicle & Forge engine";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      description = "The veco package to run.";
    };

    user = lib.mkOption {
      type = lib.types.str;
      default = "veco";
      description = "System user running the veco service.";
    };

    group = lib.mkOption {
      type = lib.types.str;
      default = "veco";
      description = "System group owning veco state and repositories.";
    };

    reposDir = lib.mkOption {
      type = lib.types.path;
      default = "/srv/gitea/repositories";
      description = "Root directory for plain bare Git repositories in nested folders.";
    };

    stateDir = lib.mkOption {
      type = lib.types.path;
      default = "/var/lib/veco";
      description = "Isolated state directory (mode 0750) for config, policy, keys, tokens, and trash.";
    };

    domain = lib.mkOption {
      type = lib.types.str;
      default = "localhost";
      description = "Public domain name used in clone URLs and API responses.";
    };

    defaultBranch = lib.mkOption {
      type = lib.types.str;
      default = "main";
      description = "Default branch name for newly initialized bare repositories.";
    };

    privateByDefault = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Whether newly created repositories default to private.";
    };

    trashRetentionDays = lib.mkOption {
      type = lib.types.ints.unsigned;
      default = 30;
      description = "Days to retain soft-deleted repositories before automatic pruning.";
    };

    httpAddr = lib.mkOption {
      type = lib.types.str;
      default = "127.0.0.1:3000";
      description = "TCP bind address for Smart HTTP Git and JSON API.";
    };

    sshAddr = lib.mkOption {
      type = lib.types.str;
      default = "0.0.0.0:2222";
      description = "TCP bind address for the built-in russh SSH server.";
    };

    sshUser = lib.mkOption {
      type = lib.types.str;
      default = cfg.user;
      description = "SSH login username accepted by veco and advertised in clone URLs.";
    };

    unixSocket = lib.mkOption {
      type = lib.types.path;
      default = "/var/lib/veco/veco.sock";
      description = "Local Unix domain socket for external GUI and hook IPC.";
    };

    maxUploadBytes = lib.mkOption {
      type = lib.types.ints.unsigned;
      default = 2147483648;
      description = "Maximum Smart HTTP request size in bytes (default 2 GiB).";
    };

    gitHttpTimeoutSecs = lib.mkOption {
      type = lib.types.ints.unsigned;
      default = 600;
      description = "Timeout in seconds for Smart HTTP Git subprocesses.";
    };

    pushToCreate = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Automatically create empty bare repositories on git push when ACL repo:create allows.";
    };

    rateLimitRpm = lib.mkOption {
      type = lib.types.ints.unsigned;
      default = 600;
      description = "Per-IP HTTP request rate limit per minute (0 disables rate limiting).";
    };

    authMaxFailuresPerMin = lib.mkOption {
      type = lib.types.ints.unsigned;
      default = 20;
      description = "Maximum failed HTTP/SSH auth attempts per minute per IP (0 disables backoff).";
    };

    environmentFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "Optional EnvironmentFile supplying secrets such as VECO_PROXY_SECRET or VECO_MUROS_TOKEN.";
    };

    auth = {
      externalLogin = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Enable optional OIDC/Kanidm reverse-proxy login headers (users & login only).";
      };

      adminGroup = lib.mkOption {
        type = lib.types.str;
        default = "git_admins";
        description = "External group granting veco admin status on login.";
      };

      trustedUnixSocket = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Trust external login headers received over the local Unix socket.";
      };

      kanidmUrl = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional Kanidm base URL metadata.";
      };
    };

    radicle = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable native Radicle COB and P2P storage integration.";
      };

      home = lib.mkOption {
        type = lib.types.path;
        default = "/var/lib/radicle";
        description = "Path to RAD_HOME containing storage/ and node/control.sock.";
      };

      defaultSeeds = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Default Radicle seed nodes.";
      };
    };

    mirror = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable integral 3-way Git mirroring.";
      };

      intervalSecs = lib.mkOption {
        type = lib.types.ints.unsigned;
        default = 300;
        description = "Periodic pull interval in seconds.";
      };

      sshAuthSock = lib.mkOption {
        type = lib.types.nullOr lib.types.path;
        default = null;
        description = "Optional SSH_AUTH_SOCK path (e.g. host ssh-tpm-agent socket).";
      };

      githubPort443 = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Route GitHub SSH mirror traffic over ssh.github.com:443.";
      };

      allowPrivatePush = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Allow pushing private repositories to external mirrors.";
      };
    };

    ci = {
      castUrl = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional cast (Nix + non-Nix) build server base URL.";
      };

      murosUrl = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Legacy alias for ci.castUrl (muros).";
      };

      bankUrl = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional bank binary cache / artifact store base URL for release links.";
      };
    };

    grammars = lib.mkOption {
      type = lib.types.attrsOf (lib.types.submodule {
        options = {
          grammarSo = lib.mkOption {
            type = lib.types.path;
            description = "Path to compiled Tree-sitter shared library (libtree-sitter-<id>.so).";
          };
          highlightsScm = lib.mkOption {
            type = lib.types.path;
            description = "Path to Tree-sitter highlights.scm query file.";
          };
          localsScm = lib.mkOption {
            type = lib.types.nullOr lib.types.path;
            default = null;
            description = "Optional path to Tree-sitter locals.scm query file.";
          };
        };
      });
      default = { };
      description = "Dynamic Tree-sitter grammars symlinked into stateDir/grammars/<id>/ (e.g. fol).";
    };

    maint = {
      gcIntervalHours = lib.mkOption {
        type = lib.types.ints.unsigned;
        default = 24;
        description = "Hours between automatic git gc and commit-graph passes.";
      };

      trashPruneIntervalHours = lib.mkOption {
        type = lib.types.ints.unsigned;
        default = 12;
        description = "Hours between expired trash cleanup passes.";
      };
    };

    extraSettings = lib.mkOption {
      type = tomlFormat.type;
      default = { };
      description = "Extra settings merged into veco config.toml.";
    };
  };

  config = lib.mkIf cfg.enable {
    users.users.${cfg.user} = {
      isSystemUser = true;
      group = cfg.group;
      home = cfg.stateDir;
      createHome = false;
    };

    users.groups.${cfg.group} = { };

    systemd.tmpfiles.rules = [
      "d ${cfg.stateDir} 0750 ${cfg.user} ${cfg.group} -"
      "d ${cfg.stateDir}/grammars 0750 ${cfg.user} ${cfg.group} -"
      "d ${cfg.reposDir} 0750 ${cfg.user} ${cfg.group} -"
    ] ++ lib.optional cfg.radicle.enable
      "d ${cfg.radicle.home} 0750 ${cfg.user} ${cfg.group} -"
      ++ lib.concatLists (lib.mapAttrsToList (id: g: [
        "d ${cfg.stateDir}/grammars/${id} 0750 ${cfg.user} ${cfg.group} -"
        "L+ ${cfg.stateDir}/grammars/${id}/libtree-sitter-${id}.so - - - - ${g.grammarSo}"
        "L+ ${cfg.stateDir}/grammars/${id}/highlights.scm - - - - ${g.highlightsScm}"
      ] ++ lib.optional (g.localsScm != null)
        "L+ ${cfg.stateDir}/grammars/${id}/locals.scm - - - - ${g.localsScm}") cfg.grammars);

    systemd.services.veco = {
      description = "veco unified Git, Radicle & Forge engine";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ] ++ lib.optional cfg.radicle.enable "radicle-node.service";
      wants = [ "network-online.target" ];

      path = [
        pkgs.git
        pkgs.openssh
        pkgs.coreutils
      ];

      environment = {
        VECO_CONFIG = "${configToml}";
        RAD_HOME = toString cfg.radicle.home;
      };

      serviceConfig = {
        User = cfg.user;
        Group = cfg.group;
        ExecStart = "${cfg.package}/bin/veco serve";
        Restart = "on-failure";
        RestartSec = "5s";
        UMask = "0027";
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ReadWritePaths = [
          cfg.stateDir
          cfg.reposDir
        ] ++ lib.optional cfg.radicle.enable cfg.radicle.home;
      } // lib.optionalAttrs (cfg.environmentFile != null) {
        EnvironmentFile = cfg.environmentFile;
      };
    };
  };
}
