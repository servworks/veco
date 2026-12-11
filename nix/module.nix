{ self }:
{ config, lib, pkgs, ... }:

let
  cfg = config.services.veco;
  tomlFormat = pkgs.formats.toml { };
  unixSocketDir = builtins.dirOf (toString cfg.unixSocket);
  unixSocketOutsideState =
    unixSocketDir != toString cfg.stateDir
    && !(lib.hasPrefix "${toString cfg.stateDir}/" unixSocketDir);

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
      } // lib.optionalAttrs (
        cfg.auth.token.hs512SecretFile != null
        || cfg.auth.token.mldsa65SecretFile != null
        || cfg.auth.token.mldsa65PubkeyFile != null
        || cfg.auth.token.hs256SecretFile != null
      ) {
        token = {
          require_registered_jti = cfg.auth.token.requireRegisteredJti;
        } // lib.optionalAttrs (cfg.auth.token.hs512SecretFile != null) {
          hs512_secret_file = toString cfg.auth.token.hs512SecretFile;
        } // lib.optionalAttrs (cfg.auth.token.mldsa65SecretFile != null) {
          mldsa65_secret_file = toString cfg.auth.token.mldsa65SecretFile;
        } // lib.optionalAttrs (cfg.auth.token.mldsa65PubkeyFile != null) {
          mldsa65_pubkey_file = toString cfg.auth.token.mldsa65PubkeyFile;
        } // lib.optionalAttrs (cfg.auth.token.hs256SecretFile != null) {
          hs256_secret_file = toString cfg.auth.token.hs256SecretFile;
        } // lib.optionalAttrs (cfg.auth.token.issuer != null) {
          issuer = cfg.auth.token.issuer;
        } // lib.optionalAttrs (cfg.auth.token.audience != null) {
          audience = cfg.auth.token.audience;
        };
      } // lib.optionalAttrs cfg.auth.proxy.enable {
        proxy = {
          trusted_proxies = cfg.auth.proxy.trustedProxies;
          trusted_unix_socket = cfg.auth.proxy.trustedUnixSocket;
          header = cfg.auth.proxy.header;
          groups_header = cfg.auth.proxy.groupsHeader;
          admin_group = cfg.auth.proxy.adminGroup;
        } // lib.optionalAttrs (cfg.auth.proxy.proxySecretFile != null) {
          proxy_secret_file = toString cfg.auth.proxy.proxySecretFile;
        };
      };

      radicle = {
        enabled = cfg.radicle.enable;
        node_enabled = cfg.radicle.nodeEnable;
        rad_home = cfg.radicle.home;
        listen = cfg.radicle.listen;
        default_seeds = cfg.radicle.defaultSeeds;
        allow_private_publish = cfg.radicle.allowPrivatePublish;
      } // lib.optionalAttrs (cfg.radicle.alias != null) {
        alias = cfg.radicle.alias;
      } // lib.optionalAttrs (cfg.radicle.passphraseFile != null) {
        passphrase_file = toString cfg.radicle.passphraseFile;
      };

      mirror = {
        enabled = cfg.mirror.enable;
        interval_secs = cfg.mirror.intervalSecs;
        github_port_443 = cfg.mirror.githubPort443;
        allow_private_push = cfg.mirror.allowPrivatePush;
      } // lib.optionalAttrs (cfg.mirror.sshAuthSock != null) {
        ssh_auth_sock = cfg.mirror.sshAuthSock;
      } // lib.optionalAttrs (cfg.mirror.sshKeyFile != null) {
        ssh_key_file = toString cfg.mirror.sshKeyFile;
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
        }
        // lib.optionalAttrs (cfg.ci.bankLfsCache != null) {
          bank_lfs_cache = cfg.ci.bankLfsCache;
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
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional EnvironmentFile supplying secrets such as VECO_PROXY_SECRET or VECO_CAST_TOKEN.";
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

      token = {
        hs512SecretFile = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Runtime path outside /nix/store to HS512 JWS secret key file (>= 64 bytes).";
        };
        mldsa65SecretFile = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Runtime path outside /nix/store to ML-DSA-65 private key or 32-byte seed file.";
        };
        mldsa65PubkeyFile = lib.mkOption {
          type = lib.types.nullOr lib.types.path;
          default = null;
          description = "Path to ML-DSA-65 verify-only public key file.";
        };
        hs256SecretFile = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Optional runtime path outside /nix/store to legacy HS256 verify-only secret file.";
        };
        issuer = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Expected JWT issuer (iss).";
        };
        audience = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = "veco";
          description = "Expected JWT audience (aud).";
        };
        requireRegisteredJti = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = "Require every JWT jti to exist in the local token ledger.";
        };
      };

      proxy = {
        enable = lib.mkEnableOption "unified [auth.proxy] trusted reverse-proxy authentication";
        trustedProxies = lib.mkOption {
          type = lib.types.listOf lib.types.str;
          default = [ ];
          description = "Trusted proxy peer IPs or CIDRs.";
        };
        trustedUnixSocket = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = "Trust proxy headers over the local Unix domain socket.";
        };
        proxySecretFile = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Runtime path outside /nix/store to file containing shared X-Proxy-Secret.";
        };
        header = lib.mkOption {
          type = lib.types.str;
          default = "X-Forwarded-Preferred-Username";
          description = "Forwarded username header name.";
        };
        groupsHeader = lib.mkOption {
          type = lib.types.str;
          default = "X-Forwarded-Groups";
          description = "Forwarded groups header name.";
        };
        adminGroup = lib.mkOption {
          type = lib.types.str;
          default = "servworks_admins";
          description = "Forwarded group granting admin privileges.";
        };
      };
    };

    radicle = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable native Radicle COB and embedded P2P storage integration.";
      };

      nodeEnable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Run the embedded in-process radicle-node runtime inside veco serve.";
      };

      home = lib.mkOption {
        type = lib.types.path;
        default = "/var/lib/radicle";
        description = "Path to RAD_HOME containing keys/, storage/, and node/control.sock.";
      };

      listen = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ "0.0.0.0:8776" ];
        description = "P2P TCP listen addresses for the embedded radicle-node (empty disables inbound TCP).";
      };

      alias = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional Radicle node alias (defaults to a sanitized domain or veco).";
      };

      passphraseFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional runtime secret file containing the passphrase for RAD_HOME/keys/radicle.";
      };

      defaultSeeds = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Default Radicle seed nodes (<nid>@<host>:<port>).";
      };

      allowPrivatePublish = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Allow publishing private repositories to Radicle P2P (disabled by default for security).";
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

      sshKeyFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional runtime OpenSSH private key file path for standalone mirror auth without an SSH agent.";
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

      bankLfsCache = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional bank cache namespace used for Git LFS batch redirects (defaults to \"lfs\").";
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

    credentials = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      description = "systemd LoadCredential entries (name -> host path) exposed under /run/credentials/veco.service/<name>.";
    };

    extraSettings = lib.mkOption {
      type = tomlFormat.type;
      default = { };
      description = "Extra settings merged into veco config.toml.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = lib.all (path: lib.hasPrefix "/" path && !lib.hasPrefix "/nix/store/" path) (builtins.attrValues cfg.credentials);
        message = "services.veco.credentials source files must be absolute runtime paths outside the Nix store.";
      }
      {
        assertion = lib.all (path: path == null || (lib.hasPrefix "/" path && !lib.hasPrefix "/nix/store/" path)) [
          cfg.environmentFile
          cfg.auth.token.hs512SecretFile
          cfg.auth.token.mldsa65SecretFile
          cfg.auth.token.hs256SecretFile
          cfg.auth.proxy.proxySecretFile
          cfg.radicle.passphraseFile
          cfg.mirror.sshKeyFile
        ];
        message = "services.veco secret file paths (*SecretFile, passphraseFile, sshKeyFile, environmentFile) must be absolute runtime paths outside /nix/store/.";
      }
    ];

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
    ] ++ lib.optional unixSocketOutsideState
      "d ${unixSocketDir} 0750 ${cfg.user} ${cfg.group} -"
      ++ lib.optional cfg.radicle.enable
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
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];

      path = [
        pkgs.git
        pkgs.coreutils
      ];

      environment = {
        VECO_SERVER_CONFIG = "${configToml}";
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
        PrivateDevices = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        ProtectClock = true;
        ProtectHostname = true;
        LockPersonality = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        RestrictNamespaces = true;
        CapabilityBoundingSet = "";
        SystemCallArchitectures = "native";
        ReadWritePaths = [
          cfg.stateDir
          cfg.reposDir
        ] ++ lib.optional unixSocketOutsideState unixSocketDir
          ++ lib.optional cfg.radicle.enable cfg.radicle.home;
      } // lib.optionalAttrs (cfg.environmentFile != null) {
        EnvironmentFile = cfg.environmentFile;
      } // lib.optionalAttrs (cfg.credentials != { }) {
        LoadCredential = lib.mapAttrsToList (name: path: "${name}:${path}") cfg.credentials;
      };
    };
  };
}
