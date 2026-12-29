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
        || cfg.auth.token.jwksUrl != null
        || cfg.auth.token.revocationsUrl != null
        || cfg.auth.token.revocationWebhookSecretFile != null
      ) {
        token = {
          require_registered_jti = cfg.auth.token.requireRegisteredJti;
          jwks_refresh_secs = cfg.auth.token.jwksRefreshSecs;
        } // lib.optionalAttrs (cfg.auth.token.hs512SecretFile != null) {
          hs512_secret_file = toString cfg.auth.token.hs512SecretFile;
        } // lib.optionalAttrs (cfg.auth.token.mldsa65SecretFile != null) {
          mldsa65_secret_file = toString cfg.auth.token.mldsa65SecretFile;
        } // lib.optionalAttrs (cfg.auth.token.mldsa65PubkeyFile != null) {
          mldsa65_pubkey_file = toString cfg.auth.token.mldsa65PubkeyFile;
        } // lib.optionalAttrs (cfg.auth.token.hs256SecretFile != null) {
          hs256_secret_file = toString cfg.auth.token.hs256SecretFile;
        } // lib.optionalAttrs (cfg.auth.token.jwksUrl != null) {
          jwks_url = cfg.auth.token.jwksUrl;
        } // lib.optionalAttrs (cfg.auth.token.revocationsUrl != null) {
          revocations_url = cfg.auth.token.revocationsUrl;
        } // lib.optionalAttrs (cfg.auth.token.revocationsBearerTokenFile != null) {
          revocations_bearer_token_file = toString cfg.auth.token.revocationsBearerTokenFile;
        } // lib.optionalAttrs (cfg.auth.token.revocationWebhookSecretFile != null) {
          revocation_webhook_secret_file = toString cfg.auth.token.revocationWebhookSecretFile;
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
        seeding_policy = cfg.radicle.seedingPolicy;
        seeding_scope = cfg.radicle.seedingScope;
        external_addresses = cfg.radicle.externalAddresses;
        relay = cfg.radicle.relay;
        peers = cfg.radicle.peers;
        seed_repos = cfg.radicle.seedRepos;
        follow_nodes = cfg.radicle.followNodes;
        onion = {
          mode = cfg.radicle.onion.mode;
        } // lib.optionalAttrs (cfg.radicle.onion.address != null) {
          address = cfg.radicle.onion.address;
        };
        i2p = {
          mode = cfg.radicle.i2p.mode;
        } // lib.optionalAttrs (cfg.radicle.i2p.address != null) {
          address = cfg.radicle.i2p.address;
        };
        limits =
          lib.optionalAttrs (cfg.radicle.limits.fetchPackReceiveMb != null) {
            fetch_pack_receive_mb = cfg.radicle.limits.fetchPackReceiveMb;
          }
          // lib.optionalAttrs (cfg.radicle.limits.fetchTimeoutSecs != null) {
            fetch_timeout_secs = cfg.radicle.limits.fetchTimeoutSecs;
          }
          // lib.optionalAttrs (cfg.radicle.limits.fetchConcurrency != null) {
            fetch_concurrency = cfg.radicle.limits.fetchConcurrency;
          }
          // lib.optionalAttrs (cfg.radicle.limits.maxInbound != null) {
            max_inbound = cfg.radicle.limits.maxInbound;
          }
          // lib.optionalAttrs (cfg.radicle.limits.maxOutbound != null) {
            max_outbound = cfg.radicle.limits.maxOutbound;
          }
          // lib.optionalAttrs (cfg.radicle.limits.routingMaxSize != null) {
            routing_max_size = cfg.radicle.limits.routingMaxSize;
          }
          // lib.optionalAttrs (cfg.radicle.limits.gossipMaxAgeSecs != null) {
            gossip_max_age_secs = cfg.radicle.limits.gossipMaxAgeSecs;
          }
          // lib.optionalAttrs (cfg.radicle.limits.maxOpenFiles != null) {
            max_open_files = cfg.radicle.limits.maxOpenFiles;
          }
          // lib.optionalAttrs (cfg.radicle.limits.routingMaxAgeSecs != null) {
            routing_max_age_secs = cfg.radicle.limits.routingMaxAgeSecs;
          }
          // lib.optionalAttrs (cfg.radicle.limits.rateInboundFill != null) {
            rate_inbound_fill = cfg.radicle.limits.rateInboundFill;
          }
          // lib.optionalAttrs (cfg.radicle.limits.rateInboundCap != null) {
            rate_inbound_cap = cfg.radicle.limits.rateInboundCap;
          }
          // lib.optionalAttrs (cfg.radicle.limits.rateOutboundFill != null) {
            rate_outbound_fill = cfg.radicle.limits.rateOutboundFill;
          }
          // lib.optionalAttrs (cfg.radicle.limits.rateOutboundCap != null) {
            rate_outbound_cap = cfg.radicle.limits.rateOutboundCap;
          };
        web = {
          enabled = cfg.radicle.web.enable;
          public_read = cfg.radicle.web.publicRead;
          pinned_repos = cfg.radicle.web.pinnedRepos;
          cors_allow_origins = cfg.radicle.web.corsAllowOrigins;
        } // lib.optionalAttrs (cfg.radicle.web.description != null) {
          description = cfg.radicle.web.description;
        } // lib.optionalAttrs (cfg.radicle.web.bannerUrl != null) {
          banner_url = cfg.radicle.web.bannerUrl;
        } // lib.optionalAttrs (cfg.radicle.web.avatarUrl != null) {
          avatar_url = cfg.radicle.web.avatarUrl;
        };
      } // lib.optionalAttrs (cfg.radicle.alias != null) {
        alias = cfg.radicle.alias;
      } // lib.optionalAttrs (cfg.radicle.passphraseFile != null) {
        passphrase_file = toString cfg.radicle.passphraseFile;
      } // lib.optionalAttrs (cfg.radicle.proxy != null) {
        proxy = cfg.radicle.proxy;
      } // lib.optionalAttrs (cfg.radicle.workers != null) {
        workers = cfg.radicle.workers;
      } // lib.optionalAttrs (cfg.radicle.maxStorageMb != null) {
        max_storage_mb = cfg.radicle.maxStorageMb;
      } // lib.optionalAttrs (cfg.radicle.userAgent != null) {
        user_agent = cfg.radicle.userAgent;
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
        // lib.optionalAttrs (cfg.ci.castTokenFile != null) {
          cast_token_file = toString cfg.ci.castTokenFile;
        }
        // lib.optionalAttrs (cfg.ci.triggerFormat != null) {
          trigger_format = cfg.ci.triggerFormat;
        }
        // lib.optionalAttrs (cfg.ci.murosUrl != null) {
          muros_url = cfg.ci.murosUrl;
        }
        // lib.optionalAttrs (cfg.ci.bankUrl != null) {
          bank_url = cfg.ci.bankUrl;
        }
        // lib.optionalAttrs (cfg.ci.bankLfsCache != null) {
          bank_lfs_cache = cfg.ci.bankLfsCache;
        }
        // lib.optionalAttrs (cfg.ci.bankTokenFile != null) {
          bank_token_file = toString cfg.ci.bankTokenFile;
        }
        // lib.optionalAttrs (cfg.ci.bankTokenExchangeUrl != null) {
          bank_token_exchange_url = cfg.ci.bankTokenExchangeUrl;
        }
        // lib.optionalAttrs (cfg.ci.bankTokenAudience != null) {
          bank_token_audience = cfg.ci.bankTokenAudience;
        };

      lfs =
        lib.optionalAttrs (cfg.lfs.endpoint != null) {
          endpoint = cfg.lfs.endpoint;
        }
        // lib.optionalAttrs (cfg.lfs.cache != null) {
          cache = cfg.lfs.cache;
        }
        // lib.optionalAttrs (cfg.lfs.tokenFile != null) {
          token_file = toString cfg.lfs.tokenFile;
        }
        // lib.optionalAttrs (cfg.lfs.tokenExchangeUrl != null) {
          token_exchange_url = cfg.lfs.tokenExchangeUrl;
        }
        // lib.optionalAttrs (cfg.lfs.tokenAudience != null) {
          token_audience = cfg.lfs.tokenAudience;
        };

      webhooks = {
        allowed_cidrs = cfg.webhooks.allowedCidrs;
      };

      backup = lib.optionalAttrs (cfg.backup.s3.endpoint != null && cfg.backup.s3.bucket != null) {
        s3 = {
          endpoint = cfg.backup.s3.endpoint;
          bucket = cfg.backup.s3.bucket;
          prefix = cfg.backup.s3.prefix;
          region = cfg.backup.s3.region;
          force_path_style = cfg.backup.s3.forcePathStyle;
        } // lib.optionalAttrs (cfg.backup.s3.accessKeyFile != null) {
          access_key_file = toString cfg.backup.s3.accessKeyFile;
        } // lib.optionalAttrs (cfg.backup.s3.secretKeyFile != null) {
          secret_key_file = toString cfg.backup.s3.secretKeyFile;
        } // lib.optionalAttrs (cfg.backup.s3.credentialsUrl != null) {
          credentials_url = cfg.backup.s3.credentialsUrl;
        } // lib.optionalAttrs (cfg.backup.s3.tokenFile != null) {
          token_file = toString cfg.backup.s3.tokenFile;
        } // lib.optionalAttrs (cfg.backup.s3.encryptionKeyFile != null) {
          encryption_key_file = toString cfg.backup.s3.encryptionKeyFile;
        } // lib.optionalAttrs (cfg.backup.s3.retentionCount != null) {
          retention_count = cfg.backup.s3.retentionCount;
        };
      };

      maint = {
        gc_interval_hours = cfg.maint.gcIntervalHours;
        trash_prune_interval_hours = cfg.maint.trashPruneIntervalHours;
      } // lib.optionalAttrs (cfg.maint.backupIntervalHours != null) {
        backup_interval_hours = cfg.maint.backupIntervalHours;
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
      default = "/var/lib/veco/repositories";
      description = "Root directory for plain bare Git repositories in nested folders.";
    };

    logFormat = lib.mkOption {
      type = lib.types.enum [ "pretty" "json" ];
      default = "pretty";
      description = "Structured log output format for veco (sets VECO_LOG_FORMAT).";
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
        jwksUrl = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Optional dynamic PQ JWKS discovery URL (/.well-known/servworks-pq-jwks.json).";
        };
        jwksRefreshSecs = lib.mkOption {
          type = lib.types.ints.unsigned;
          default = 300;
          description = "Refresh interval in seconds for dynamic PQ JWKS polling.";
        };
        revocationsUrl = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Optional upstream revocation feed URL polled periodically.";
        };
        revocationsBearerTokenFile = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Optional runtime path outside /nix/store to Bearer token file for revocationsUrl.";
        };
        revocationWebhookSecretFile = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Optional runtime path outside /nix/store to HMAC-SHA256 secret file verifying POST /api/v1/internal/revocations.";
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

      seedingPolicy = lib.mkOption {
        type = lib.types.enum [ "block" "allow" ];
        default = "block";
        description = "Default Radicle seeding policy for unknown repositories.";
      };

      seedingScope = lib.mkOption {
        type = lib.types.enum [ "followed" "all" ];
        default = "followed";
        description = "Default Radicle seeding scope applied when seedingPolicy is allow.";
      };

      externalAddresses = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Publicly advertised Radicle P2P addresses (host:8776, *.onion:8776, *.b32.i2p:8776).";
      };

      proxy = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional global SOCKS5 proxy address (host:port) for outbound Radicle connections.";
      };

      onion = {
        mode = lib.mkOption {
          type = lib.types.enum [ "drop" "forward" "proxy" ];
          default = "drop";
          description = "Routing mode for Tor .onion peer addresses.";
        };
        address = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Tor SOCKS5 proxy address (e.g. 127.0.0.1:9050) when onion.mode is proxy.";
        };
      };

      i2p = {
        mode = lib.mkOption {
          type = lib.types.enum [ "drop" "forward" "proxy" ];
          default = "drop";
          description = "Routing mode for I2P .b32.i2p peer addresses.";
        };
        address = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "I2P SOCKS5 proxy address when i2p.mode is proxy.";
        };
      };

      relay = lib.mkOption {
        type = lib.types.enum [ "auto" "always" "never" ];
        default = "auto";
        description = "Gossip relay mode for the embedded radicle-node.";
      };

      peers = lib.mkOption {
        type = lib.types.enum [ "dynamic" "static" ];
        default = "dynamic";
        description = "Peer discovery strategy (dynamic network discovery or static defaultSeeds only).";
      };

      workers = lib.mkOption {
        type = lib.types.nullOr lib.types.ints.positive;
        default = null;
        description = "Optional worker thread count for radicle-node.";
      };

      maxStorageMb = lib.mkOption {
        type = lib.types.nullOr lib.types.ints.positive;
        default = null;
        description = "Optional soft storage cap in MiB for RAD_HOME/storage enforced before seeding new external repos.";
      };

      seedRepos = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Declarative external Radicle RIDs to seed on startup (rad:z... or rad:z...:all|followed).";
      };

      followNodes = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Declarative Radicle peer Node IDs to follow on startup (z6Mk... or z6Mk...:alias).";
      };

      limits = {
        fetchPackReceiveMb = lib.mkOption {
          type = lib.types.nullOr lib.types.ints.positive;
          default = null;
          description = "Maximum Git pack size accepted per fetch in MiB.";
        };
        fetchTimeoutSecs = lib.mkOption {
          type = lib.types.nullOr lib.types.ints.positive;
          default = null;
          description = "Per-stream fetch inactivity timeout in seconds.";
        };
        fetchConcurrency = lib.mkOption {
          type = lib.types.nullOr lib.types.ints.positive;
          default = null;
          description = "Maximum concurrent fetches per peer connection.";
        };
        maxInbound = lib.mkOption {
          type = lib.types.nullOr lib.types.ints.positive;
          default = null;
          description = "Maximum inbound peer connections.";
        };
        maxOutbound = lib.mkOption {
          type = lib.types.nullOr lib.types.ints.positive;
          default = null;
          description = "Maximum outbound peer connections.";
        };
        routingMaxSize = lib.mkOption {
          type = lib.types.nullOr lib.types.ints.positive;
          default = null;
          description = "Maximum routing table entries.";
        };
        gossipMaxAgeSecs = lib.mkOption {
          type = lib.types.nullOr lib.types.ints.positive;
          default = null;
          description = "Maximum gossip age in seconds.";
        };
        maxOpenFiles = lib.mkOption {
          type = lib.types.nullOr lib.types.ints.positive;
          default = null;
          description = "Maximum open file descriptors for radicle-node.";
        };
        routingMaxAgeSecs = lib.mkOption {
          type = lib.types.nullOr lib.types.ints.positive;
          default = null;
          description = "Maximum routing table entry age in seconds before pruning.";
        };
        rateInboundFill = lib.mkOption {
          type = lib.types.nullOr lib.types.float;
          default = null;
          description = "Inbound peer rate limiter fill rate (tokens/sec).";
        };
        rateInboundCap = lib.mkOption {
          type = lib.types.nullOr lib.types.ints.positive;
          default = null;
          description = "Inbound peer rate limiter burst capacity.";
        };
        rateOutboundFill = lib.mkOption {
          type = lib.types.nullOr lib.types.float;
          default = null;
          description = "Outbound peer rate limiter fill rate (tokens/sec).";
        };
        rateOutboundCap = lib.mkOption {
          type = lib.types.nullOr lib.types.ints.positive;
          default = null;
          description = "Outbound peer rate limiter burst capacity.";
        };
      };

      userAgent = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional Radicle user-agent advertised to peers (e.g. /veco:0.6.0/).";
      };

      web = {
        enable = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Enable radicle-httpd-compatible public seed JSON API and RID Smart HTTP clone.";
        };
        publicRead = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Allow anonymous read-only access to public repositories in RAD_HOME/storage.";
        };
        pinnedRepos = lib.mkOption {
          type = lib.types.listOf lib.types.str;
          default = [ ];
          description = "Curated Radicle RIDs highlighted under ?show=pinned.";
        };
        description = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Optional public seed description.";
        };
        bannerUrl = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Optional banner URL for Radicle web explorers.";
        };
        avatarUrl = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Optional avatar URL for Radicle web explorers.";
        };
        corsAllowOrigins = lib.mkOption {
          type = lib.types.listOf lib.types.str;
          default = [ "*" ];
          description = "Allowed CORS origins on read-only radicle-httpd endpoints.";
        };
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

      castTokenFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional runtime path outside /nix/store to bearer token file for CI triggers.";
      };

      triggerFormat = lib.mkOption {
        type = lib.types.nullOr (lib.types.enum [ "gitea_webhook" "cast_v1" "legacy" ]);
        default = null;
        description = "Direct CI trigger payload format (cast_v1 default, gitea_webhook, or legacy).";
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

      bankTokenFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional runtime path outside /nix/store to bearer/subject token file for Git LFS batch proxying.";
      };

      bankTokenExchangeUrl = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional RFC 8693 token-exchange URL used to mint short-lived Git LFS bearer tokens.";
      };

      bankTokenAudience = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional audience requested during Git LFS RFC 8693 token exchange (defaults to \"bank\").";
      };
    };

    lfs = {
      endpoint = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional generic Git LFS backend base URL (preferred over ci.bankUrl).";
      };
      cache = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional Git LFS cache namespace segment (defaults to \"lfs\").";
      };
      tokenFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional runtime path outside /nix/store to bearer/subject token file for Git LFS proxying.";
      };
      tokenExchangeUrl = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional RFC 8693 token-exchange URL for short-lived Git LFS bearer tokens.";
      };
      tokenAudience = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional audience requested during Git LFS RFC 8693 token exchange (defaults to \"bank\").";
      };
    };

    webhooks = {
      allowedCidrs = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Explicit IP addresses or CIDR ranges permitted for outbound webhook delivery despite the default SSRF private-IP blocklist.";
      };
    };

    backup = {
      s3 = {
        endpoint = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Optional generic S3-compatible endpoint URL for veco maint backup uploads.";
        };
        bucket = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Target S3 bucket for veco maint backup uploads.";
        };
        prefix = lib.mkOption {
          type = lib.types.str;
          default = "";
          description = "Optional S3 object key prefix for backup uploads.";
        };
        region = lib.mkOption {
          type = lib.types.str;
          default = "us-east-1";
          description = "SigV4 signing region for S3 backup uploads.";
        };
        forcePathStyle = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Use path-style URLs ({endpoint}/{bucket}/{key}) for S3 backup uploads.";
        };
        accessKeyFile = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Optional runtime path outside /nix/store to S3 access key ID file.";
        };
        secretKeyFile = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Optional runtime path outside /nix/store to S3 secret access key file.";
        };
        credentialsUrl = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Optional ephemeral S3 credentials exchange URL.";
        };
        tokenFile = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Optional runtime path outside /nix/store to bearer token file for credentialsUrl.";
        };
        encryptionKeyFile = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Optional runtime path outside /nix/store to 32-byte AES-256-GCM key file for encrypted backups.";
        };
        retentionCount = lib.mkOption {
          type = lib.types.nullOr lib.types.ints.unsigned;
          default = null;
          description = "Optional maximum number of backups to retain under the prefix.";
        };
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

      backupIntervalHours = lib.mkOption {
        type = lib.types.nullOr lib.types.ints.unsigned;
        default = null;
        description = "Optional hours between scheduled S3 backup uploads.";
      };
    };

    credentials = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      description = "systemd LoadCredential entries (name -> host path) exposed under /run/credentials/veco.service/<name>.";
    };

    extraPackages = lib.mkOption {
      type = lib.types.listOf lib.types.package;
      default = [ ];
      description = "Extra packages added to veco and veco-admin PATH.";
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
          cfg.auth.token.revocationsBearerTokenFile
          cfg.auth.token.revocationWebhookSecretFile
          cfg.auth.proxy.proxySecretFile
          cfg.radicle.passphraseFile
          cfg.mirror.sshKeyFile
          cfg.ci.castTokenFile
          cfg.ci.bankTokenFile
          cfg.lfs.tokenFile
          cfg.backup.s3.accessKeyFile
          cfg.backup.s3.secretKeyFile
          cfg.backup.s3.tokenFile
          cfg.backup.s3.encryptionKeyFile
        ];
        message = "services.veco secret file paths (*SecretFile, passphraseFile, sshKeyFile, environmentFile) must be absolute runtime paths outside /nix/store/.";
      }
      {
        assertion = cfg.radicle.onion.mode != "proxy"
          || (cfg.radicle.onion.address != null && builtins.stringLength (lib.trim cfg.radicle.onion.address) > 0);
        message = "services.veco.radicle.onion.address must be a non-empty address when services.veco.radicle.onion.mode = \"proxy\".";
      }
      {
        assertion = cfg.radicle.i2p.mode != "proxy"
          || (cfg.radicle.i2p.address != null && builtins.stringLength (lib.trim cfg.radicle.i2p.address) > 0);
        message = "services.veco.radicle.i2p.address must be a non-empty address when services.veco.radicle.i2p.mode = \"proxy\".";
      }
      {
        assertion = cfg.radicle.limits.rateInboundFill == null || cfg.radicle.limits.rateInboundFill > 0;
        message = "services.veco.radicle.limits.rateInboundFill must be > 0.";
      }
      {
        assertion = cfg.radicle.limits.rateOutboundFill == null || cfg.radicle.limits.rateOutboundFill > 0;
        message = "services.veco.radicle.limits.rateOutboundFill must be > 0.";
      }
    ];

    users.users.${cfg.user} = {
      isSystemUser = true;
      group = cfg.group;
      home = cfg.stateDir;
      createHome = false;
    };

    users.groups.${cfg.group} = { };

    environment.systemPackages = [
      cfg.package
      (pkgs.writeShellScriptBin "veco-admin" ''
        io_flag="--pipe"
        if [ -t 0 ] && [ -t 1 ]; then
          io_flag="--pty"
        fi
        exec systemd-run \
          "$io_flag" \
          --quiet --wait --collect --service-type=exec \
          -p User=${lib.escapeShellArg cfg.user} -p Group=${lib.escapeShellArg cfg.group} \
          -p ReadWritePaths=${lib.escapeShellArg (toString cfg.stateDir)} \
          -p ReadWritePaths=${lib.escapeShellArg (toString cfg.reposDir)} \
          ${lib.optionalString cfg.radicle.enable "-p ReadWritePaths=${lib.escapeShellArg (toString cfg.radicle.home)}"} \
          ${lib.optionalString (cfg.environmentFile != null) "-p EnvironmentFile=${lib.escapeShellArg (toString cfg.environmentFile)}"} \
          --setenv=PATH=${lib.escapeShellArg (lib.makeBinPath ([ pkgs.git pkgs.coreutils pkgs.sqlite ] ++ cfg.extraPackages))} \
          --setenv=VECO_SERVER_CONFIG=${lib.escapeShellArg "${configToml}"} \
          ${lib.optionalString cfg.radicle.enable "--setenv=RAD_HOME=${lib.escapeShellArg (toString cfg.radicle.home)}"} \
          ${lib.concatMapStringsSep " " (c: "-p LoadCredential=${lib.escapeShellArg c}") (lib.mapAttrsToList (n: p: "${n}:${p}") cfg.credentials)} \
          -- ${cfg.package}/bin/veco admin "$@"
      '')
    ];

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
        pkgs.sqlite
      ] ++ cfg.extraPackages;

      environment = {
        VECO_SERVER_CONFIG = "${configToml}";
        VECO_LOG_FORMAT = cfg.logFormat;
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
