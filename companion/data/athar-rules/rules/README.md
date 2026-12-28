# Rules

Each file is one Athar rule describing one network service. The format is defined in [spec/athar-spec.md](../spec/athar-spec.md). To turn a search-engine query into a rule, or to let an AI agent do it, see [AGENTS.md](../AGENTS.md).

## Layout

One folder per category, using the controlled category list from the spec:

```text
rules/
├── ai-infrastructure/
│   ├── agent_zero_web_dec26.yml                    Agent Zero console and login page
│   ├── ailice_web_dec26.yml                        AIlice Web Interface
│   ├── antares_web_dec26.yml                       Antares web interface
│   ├── autogen_studio_api_dec26.yml                AutoGen Studio API (opt-in OpenAPI probe)
│   ├── chainlit_page_nov26.yml                     Chainlit application, default Open Graph URL
│   ├── chromadb_trace_header_nov26.yml             Chroma server trace header
│   ├── comfyui_title_dec26.yml                     ComfyUI frontend title
│   ├── deepseek_harness_web_dec26.yml              DeepSeek Harness web interface (opt-in manifest)
│   ├── deerflow_web_dec26.yml                      DeerFlow Web Interface
│   ├── flowise_title_dec26.yml                     Flowise console title
│   ├── gradio_config_nov26.yml                     Gradio application, with version
│   ├── hermes_agent_web_dec26.yml                  Hermes Agent web interface
│   ├── jupyter_redirect_nov26.yml                  Jupyter server redirect
│   ├── langflow_title_dec26.yml                    Langflow frontend title
│   ├── litellm_title_nov26.yml                     LiteLLM proxy API documentation title
│   ├── mlflow_page_nov26.yml                       MLflow tracking server page
│   ├── ollama_body_dec26.yml                       Ollama root response body
│   ├── omniharness_web_dec26.yml                   OmniHarness Web Interface
│   ├── open_webui_title_dec26.yml                  Open WebUI frontend title
│   ├── openclaw_web_dec26.yml                      OpenClaw Control Web Interface
│   ├── openhands_web_dec26.yml                     OpenHands Web Interface
│   ├── openharness_web_dec26.yml                   OpenHarness Studio Web Interface
│   ├── openjarvis_web_dec26.yml                    OpenJarvis Web Interface
│   ├── optuna_dashboard_nov26.yml                  Optuna Dashboard, redirect and probed title
│   ├── phoenix_version_header_nov26.yml            Arize Phoenix version header
│   ├── qdrant_root_nov26.yml                       Qdrant root document, with version
│   ├── raven_web_dec26.yml                         Raven Web Interface
│   ├── streamlit_page_nov26.yml                    Streamlit application shell
│   ├── telefonica_agenthound_web_dec26.yml         Telefónica AgentHound architecture analysis interface
│   └── tensorboard_page_nov26.yml                  TensorBoard page
├── c2/
│   ├── adaptixc2_404_page_dec26.yml                AdaptixC2 default 404 page
│   ├── adaptixc2_page_nov26.yml                    AdaptixC2 page
│   ├── adaptixc2_server_header_dec26.yml           AdaptixC2 teamserver header
│   ├── airstrike_public_page_dec26.yml             AirStrike Web Interface
│   ├── ares_server_header_dec26.yml                Ares RAT Server header
│   ├── asyncrat_cert_nov26.yml                     AsyncRAT default server certificate
│   ├── babysh4rk_public_page_dec26.yml             BabySh4rk Web Console
│   ├── beavertail_download_dec26.yml               BeaverTail /pdown payload download (active, -probes)
│   ├── bitrat_subject_cn_dec26.yml                 BitRAT TLS subject common name
│   ├── branded_profile_certs_dec26.yml             Branded TLS certificate profile identities
│   ├── brute_ratel_c4_reported_cert_dec26.yml      Brute Ratel C4 historical listener certificate
│   ├── c3_public_page_dec26.yml                    C3 WebController
│   ├── caldera_title_nov26.yml                     MITRE Caldera web interface title
│   ├── captivecrunch_dashboard_realm_dec26.yml     CaptiveCrunch Blue Team Dashboard authentication realm
│   ├── chaos_rat_page_dec26.yml                    CHAOS RAT web page hash
│   ├── cobaltstrike_cert_nov26.yml                 Cobalt Strike default certificates
│   ├── cobaltstrike_cert_sha256_dec26.yml          Cobalt Strike certificate SHA-256 set (21)
│   ├── cobaltstrike_cert_sha256_nov26.yml          Cobalt Strike certificate fingerprints
│   ├── cobaltstrike_profile_certs_dec26.yml        Public malleable profile certificate identities
│   ├── covenant_cert_nov26.yml                     Covenant default certificate
│   ├── covenant_title_nov26.yml                    Covenant web console title
│   ├── crimsonrat_banner_dec26.yml                 CrimsonRAT command banner
│   ├── cyberc2_title_nov26.yml                     CyberC2 title
│   ├── dcrat_cert_nov26.yml                        DcRat default server certificate
│   ├── dcrat_qwqdanchun_issuer_dec26.yml           DcRat family certificate issuer (qwqdanchun)
│   ├── deimos_page_nov26.yml                       DeimosC2 Go 404 page and example certificate
│   ├── deimos_public_page_dec26.yml                Deimos C2 Web Interface
│   ├── desredteam_favicon_nov26.yml                DesRedTeam favicon
│   ├── desredteam_title_nov26.yml                  DesRedTeam and DesShell title
│   ├── empire_page_dec26.yml                       Empire listener default page hash
│   ├── endgame_operator_console_dec26.yml          ENDGAME operator console title and UI selectors
│   ├── fpspy_body_dec26.yml                        FPSpy "Million OK !!!!" response
│   ├── fudgec2_login_page_dec26.yml                FudgeC2 web interface
│   ├── gatesentinel_page_dec26.yml                 GateSentinel default 404 and favicon
│   ├── geacon_pro_cert_nov26.yml                   Geacon_Pro certificate
│   ├── gh0st_banner_dec26.yml                      Gh0st RAT banner flag
│   ├── hak5_cloud_c2_favicon_nov26.yml             Hak5 Cloud C2 favicon
│   ├── hak5_cloud_c2_page_nov26.yml                Hak5 Cloud C2 page hashes
│   ├── hak5_cloud_c2_title_nov26.yml               Hak5 Cloud C2 title
│   ├── hardhatc2_interface_dec26.yml               HardHatC2 web interface
│   ├── havoc_page_nov26.yml                        Havoc X-Havoc response header
│   ├── hypeagent_cert_nov26.yml                    HypeAgent C2 certificate
│   ├── incalmo_api_root_dec26.yml                  Incalmo C2 API root response
│   ├── khaos_operator_favicon_dec26.yml            KHAOS operator console title and PNG SHA-256
│   ├── l3mon_manager_login_dec26.yml               L3MON Manager login page (opt-in)
│   ├── l3mon_manager_title_dec26.yml               L3MON Manager panel title
│   ├── lapdogs_shortleash_cert_dec26.yml           LapDogs ShortLeash TLS certificate
│   ├── merlin_testing_cert_dec26.yml               Merlin public testing certificate
│   ├── metasploit_cert_nov26.yml                   Metasploit self-signed CA certificate
│   ├── moobot_page_dec26.yml                       Moobot page hash
│   ├── mythic_cert_nov26.yml                       Mythic certificate organisation
│   ├── mythic_favicon_dec26.yml                    Mythic favicon
│   ├── mythic_http_profile_headers_dec26.yml       HTTP headers shared by jQuery-style C2 profiles
│   ├── mythic_login_web_dec26.yml                  Mythic web interface
│   ├── netsupport_server_header_nov26.yml          NetSupport Gateway server header
│   ├── nighthawk_response_nov26.yml                Nighthawk C2 default response
│   ├── nimplant_server_header_nov26.yml            NimPlant listener server header
│   ├── northstar_operator_login_dec26.yml          NorthStarC2 redirect and opt-in login title
│   ├── nuages_interface_dec26.yml                  Nuages Dashboard web interface
│   ├── obsidianstrike_title_nov26.yml              ObsidianStrike C2 title
│   ├── octoc2_public_page_dec26.yml                OctoC2 Operator Dashboard
│   ├── octopus_root_body_dec26.yml                 Octopus stock listener page
│   ├── orcus_subject_cn_dec26.yml                  Orcus RAT TLS subject common name
│   ├── oyster_page_nov26.yml                       Oyster backdoor page hash
│   ├── pantegana_cert_dec26.yml                    Pantegana default certificate
│   ├── pivotc2_body_nov26.yml                      Pivot-C2 response body marker
│   ├── pivotc2_cert_nov26.yml                      Pivot-C2 certificate
│   ├── polaredge_wwie_cert_dec26.yml               PolarEdge-associated wwie certificate
│   ├── poshc2_cert_nov26.yml                       PoshC2 default certificate issuer
│   ├── powerhub_interface_dec26.yml                PowerHub web interface
│   ├── pupy_cert_nov26.yml                         Pupy RAT certificate pattern
│   ├── purerat_cert_nov26.yml                      PureRAT agent certificate
│   ├── pyramid_headers_nov26.yml                   Pyramid C2 default authentication headers
│   ├── quasar_cert_dec26.yml                       QuasarRAT default server CA certificate
│   ├── ransomhub_python_c2_page_nov26.yml          RansomHub Python C2 page
│   ├── realm_tavern_page_dec26.yml                 Realm Tavern web interface
│   ├── redguard_redirect_dec26.yml                 RedGuard redirector
│   ├── remcos_trails_certificates_dec26.yml        Remcos-associated TLS certificate reuse
│   ├── rogue_c2_body_nov26.yml                     Rogue C2 page
│   ├── roofdeck_mkcert_issuer_dec26.yml            ROOFDECK-associated TLS certificate issuer
│   ├── salt_typhoon_ssh_banner_nov26.yml           Salt Typhoon ClosedSSH banner
│   ├── sectoprat_banner_dec26.yml                  SectopRAT encryption status banner
│   ├── sectoprat_http_dec26.yml                    SectopRAT HTTP 404 with wildcard Host header
│   ├── shad0w_bundled_cert_dec26.yml               SHAD0W bundled TLS leaf SHA-256
│   ├── sliver_cert_nov26.yml                       Sliver multiplayer certificate
│   ├── smokedham_page_nov26.yml                    SMOKEDHAM page hashes
│   ├── sovereign_title_nov26.yml                   Sovereign web console title
│   ├── spacex1337_title_nov26.yml                  Space X 1337 C2 login title
│   ├── sparkrat_console_bundle_dec26.yml           SparkRAT console title and release bundle
│   ├── starkiller_page_dec26.yml                   Starkiller web interface
│   ├── stratum_c2_public_page_dec26.yml            Stratum C2 Web Interface
│   ├── stratum_c2_stock_icon_dec26.yml             Stratum C2 Favicon
│   ├── supershell_page_nov26.yml                   Supershell C2 page
│   ├── tuoni_cert_nov26.yml                        Tuoni C2 certificate
│   ├── viper_favicon_nov26.yml                     Viper C2 favicon
│   ├── viper_hashes_dec26.yml                      Viper certificate, favicon and page hashes
│   ├── viper_title_nov26.yml                       Viper C2 page
│   ├── voidlink_basic_auth_nov26.yml               VoidLink C2 Basic auth realm
│   ├── vshell_favicon_nov26.yml                    Vshell C2 favicon
│   └── vshell_title_nov26.yml                      Vshell C2 management platform
├── cms/
│   └── wagtail_welcome_page_nov26.yml              Wagtail default welcome page
├── database/
│   ├── etcd_version_nov26.yml                      etcd, 404 and probed version document
│   ├── h2_console_nov26.yml                        H2 database web console
│   ├── meilisearch_dashboard_nov26.yml             Meilisearch mini-dashboard title
│   ├── meilisearch_running_nov26.yml               Meilisearch production status document
│   ├── pocketbase_health_nov26.yml                 PocketBase, JSON 404 and probed health document
│   ├── rqlite_version_header_nov26.yml             rqlite version header
│   ├── victoriametrics_root_nov26.yml              VictoriaMetrics single-node root page
│   └── zincsearch_header_nov26.yml                 ZincSearch version header
├── iot/
│   ├── go2rtc_title_nov26.yml                      go2rtc web interface title
│   ├── mediamtx_server_header_nov26.yml            MediaMTX Server header
│   ├── nodered_page_nov26.yml                      Node-RED editor page
│   ├── octoprint_login_nov26.yml                   OctoPrint login page (active, -probes)
│   └── octoprint_version_nov26.yml                 OctoPrint version attribute, with version
├── malware-panel/
│   ├── amatera_title_dec26.yml                     Amatera Stealer panel title
│   ├── hades_panel_dec26.yml                       Hades ransomware user control panel
│   ├── hookbot_favicon_nov26.yml                   HookBot panel favicon
│   ├── hookbot_title_nov26.yml                     HookBot panel
│   ├── matanbuchus_title_nov26.yml                 Matanbuchus panel login
│   ├── meduza_favicon_nov26.yml                    Meduza Stealer panel favicon
│   ├── meduza_title_nov26.yml                      Meduza Stealer panel
│   ├── stealc_v2_page_nov26.yml                    StealC v2 panel page hash
│   ├── unamwebpanel_web_dec26.yml                  UnamWebPanel web interface
│   └── vpnbrute_panel_dec26.yml                    VPNBrute panel heading
├── offensive-tool/
│   ├── agenthound_analysis_web_dec26.yml           AgentHound analysis server
│   ├── aof_agenticpentest_web_dec26.yml            AgenticPentest web interface
│   ├── aof_agentsmith_web_dec26.yml                AgentSmith web interface
│   ├── aof_ai_infra_guard_favicon_nov26.yml        AI-Infra-Guard favicon
│   ├── aof_ai_infra_guard_page_nov26.yml           AI-Infra-Guard web console page
│   ├── aof_ai_pentest_lab_dec26.yml                AI Pentest Lab Platform
│   ├── aof_ai_redteamengine_web_dec26.yml          AI Red Team Engine web interface
│   ├── aof_aida_nov26.yml                          AIDA dashboard title
│   ├── aof_airecon_web_dec26.yml                   AIRecon web interface
│   ├── aof_ars0n_v2_dashboard_dec26.yml            Ars0n Framework v2 web interface
│   ├── aof_artex_aegisloop_dec26.yml               AegisLoop
│   ├── aof_artex_bob_research_labs_dec26.yml       Bob Research Labs
│   ├── aof_artex_cc_web_dec26.yml                  ARTEX-CC web interface
│   ├── aof_aiscan_n_login_dec26.yml                AiScan-N web login
│   ├── aof_artex_favicon_png_dec26.yml             ARTEX complete PNG favicon
│   ├── aof_artex_favicon_truncated_censys_dec26.yml ARTEX truncated favicon (Censys)
│   ├── aof_artex_nov26.yml                         family rule
│   ├── aof_artex_antifox_nov26.yml                 AntiFox variant
│   ├── aof_artex_antifox_favicon_nov26.yml         AntiFox favicon, MurmurHash3
│   ├── aof_artex_antifox_favicon_sha256_nov26.yml  AntiFox favicon, SHA-256
│   ├── aof_artex_artex_favicon_nov26.yml           ARTEX favicon
│   ├── aof_artex_artex_nov26.yml                   ARTEX variant
│   ├── aof_artex_tls_leaf_dec26.yml                ARTEX reported leaf certificate
│   ├── aof_artex_basic_auth_nov26.yml              ARTEX behind Basic auth
│   ├── aof_artex_gateway_dec26.yml                 ARTEX access gateway realm or server header
│   ├── aof_artex_frontend_files_nov26.yml          SHA-256 of the family's frontend stylesheets
│   ├── aof_artex_llm_console_nov26.yml             LLM-driven console phrase
│   ├── aof_artex_opx_nov26.yml                     OPX rebrand with an operations console title
│   ├── aof_artex_rebrands_nov26.yml                family without ARTEX's title or favicon
│   ├── aof_artex_redirect_stub_nov26.yml           ARTEX page that redirects to the console
│   ├── aof_artex_restricted_401_dec26.yml          ARTEX Basic auth 401 with the default Fiber realm (low confidence)
│   ├── aof_artex_scopeweaver_nov26.yml             ScopeWeaver variant
│   ├── aof_artex_stylesheet_nov26.yml              paths of the family's frontend stylesheets
│   ├── aof_autocve_nov26.yml                       AutoCVE title
│   ├── aof_autocve_favicon_nov26.yml               favicon, MurmurHash3
│   ├── aof_autocve_favicon_sha256_nov26.yml        favicon, SHA-256
│   ├── aof_blacksmithai_dec26.yml                  Blacksmith AI dashboard
│   ├── aof_bugtraceai_nov26.yml                    BugTraceAI-WEB dashboard title
│   ├── aof_bulwark_favicon_dec26.yml               Bulwark PNG favicon
│   ├── aof_bulwark_web_dec26.yml                   Bulwark web interface
│   ├── aof_cairn_nov26.yml                         console title of the Cairn fork CL-STA-1238 used
│   ├── aof_cairn_body_nov26.yml                    Cairn upstream console
│   ├── aof_cairn_cert_nov26.yml                    the fork's certificate, common name
│   ├── aof_cairn_cert_org_nov26.yml                the fork's certificate, organisation
│   ├── aof_cairn_public_page_dec26.yml             Cairn English Console
│   ├── aof_cairn_stock_icon_dec26.yml              Cairn Favicon
│   ├── aof_cat_dec26.yml                           Cat console
│   ├── aof_cat_favicon_dec26.yml                   Cat favicons
│   ├── aof_chying_agent_dec26.yml                  CHYing-agent dashboard
│   ├── aof_clearwing_public_page_dec26.yml         Clearwing Web Interface
│   ├── aof_cyber_harness_nov26.yml                 cyber-harness workbench title and theme key
│   ├── aof_chufeng_agent_core_web_dec26.yml        Chufeng Agent Core web interface
│   ├── aof_cyberstrike_web_dec26.yml               CyberStrike web interface
│   ├── aof_cyberstrikeai_nov26.yml                 CyberStrikeAI title
│   ├── aof_cyberstrikeai_cert_nov26.yml            default certificate
│   ├── aof_cyberstrikeai_favicon_nov26.yml         favicon, MurmurHash3
│   ├── aof_cyberstrikeai_favicon_sha256_nov26.yml  favicon, SHA-256
│   ├── aof_cyberstrikeai_wordmark_nov26.yml        wordmark in the classic interface
│   ├── aof_decepticon_nov26.yml                    Decepticon legacy dashboard title
│   ├── aof_decepticon_sandbox_dec26.yml            Decepticon sandbox daemon Swagger UI (opt-in)
│   ├── aof_deepaudit_nov26.yml                     DeepAudit title
│   ├── aof_deepaudit_favicon_nov26.yml             favicon, MurmurHash3
│   ├── aof_deepaudit_favicon_sha256_nov26.yml      favicon, SHA-256
│   ├── aof_flounder_dec26.yml                      Flounder dashboard
│   ├── aof_hackdog_dec26.yml                       HACK DOG console
│   ├── aof_hackdog_favicon_dec26.yml               HACK DOG favicons
│   ├── aof_hackerai_favicon_dec26.yml              HackerAI family favicon
│   ├── aof_hackerai_kangcopas_dec26.yml            KangCopas AI
│   ├── aof_halberdstrike_dec26.yml                 HalberdStrike dashboard
│   ├── aof_heaven_dec26.yml                        HEAVEN dashboard
│   ├── aof_heimdall_agent_dec26.yml                Heimdall Agent dashboard
│   ├── aof_hexstrike_ai_document_dec26.yml         HexStrike AI Tools API (opt-in)
│   ├── aof_jiutouniao_web_dec26.yml                Jiutouniao web interface
│   ├── aof_kestrel_agent_public_page_dec26.yml     Kestrel Agent Dashboard
│   ├── aof_luan1aoagent_nov26.yml                  LuaN1aoAgent workbench title
│   ├── aof_lyrie_web_dec26.yml                     Lyrie Agent Command Center
│   ├── aof_mcp_kali_server_health_dec26.yml        MCP-Kali-Server health response
│   ├── aof_mergen_mcp_nov26.yml                    Mergen MCP dashboard title
│   ├── aof_moxy_dec26.yml                          Moxy title and favicon
│   ├── aof_muteki_web_dec26.yml                    Muteki web interface
│   ├── aof_neurosploit_public_page_dec26.yml       NeuroSploit Web Interface
│   ├── aof_neurosploit_stock_icon_dec26.yml        NeuroSploit Favicon
│   ├── aof_nyxstrike_nov26.yml                     NyxStrike dashboard title
│   ├── aof_oktos_favicon_sha256_dec26.yml          Oktos SHA256 Favicon Hash
│   ├── aof_oktos_favicon_dec26.yml                 Oktos MurmurHash3 Favicon Hash
│   ├── aof_oktos_title_dec26.yml                   Oktos title
│   ├── aof_open_kritt_nov26.yml                    open-kritt workspace title
│   ├── aof_pentagi_cert_nov26.yml                  default certificate, issuer
│   ├── aof_pentagi_cert_san_nov26.yml              default certificate, DNS name
│   ├── aof_pentagi_favicon_nov26.yml               favicons, MurmurHash3
│   ├── aof_pentagi_favicon_sha256_nov26.yml        favicons, SHA-256
│   ├── aof_pentagi_public_page_dec26.yml           PentAGI Web Interface
│   ├── aof_pentest_ai_document_dec26.yml           Pentest-AI Dashboard (opt-in)
│   ├── aof_pentest_copilot_local_ui_dec26.yml      Pentest Copilot Local Frontend
│   ├── aof_pentest_harness_dec26.yml               Pentest Harness dashboard
│   ├── aof_pentest_swarm_dashboard_dec26.yml       Pentest Swarm AI standalone Next.js dashboard
│   ├── aof_pentest_swarm_local_deck_dec26.yml      Pentest Swarm AI Local Operations Deck
│   ├── aof_pentestcode_nov26.yml                   PentestCode web interface title
│   ├── aof_pentestkit_web_dec26.yml                PentestKit live engagement dashboard
│   ├── aof_phalanx_warroom_dec26.yml               PHALANX War Room dashboard
│   ├── aof_qtzuu_dec26.yml                         Qtzuu workbench
│   ├── aof_redamon_nov26.yml                       RedAmon title
│   ├── aof_redamon_favicon_nov26.yml               favicons, MurmurHash3
│   ├── aof_redamon_favicon_sha256_nov26.yml        favicons, SHA-256
│   ├── aof_redcell_nov26.yml                       RedCell console title
│   ├── aof_redwitness_web_dec26.yml                RedWitness
│   ├── aof_sapper_v2_web_dec26.yml                 sapper-v2 web interface
│   ├── aof_sqlmap_skynet_dashboard_dec26.yml       SQLMap Skynet web interface
│   ├── aof_strikeagent_atkbrain_web_dec26.yml      StrikeAgent AtkBrain-Flash web interface
│   ├── aof_strix_nov26.yml                         Strix results viewer title
│   ├── aof_strix_favicon_nov26.yml                 viewer icon, MurmurHash3
│   ├── aof_strix_favicon_sha256_nov26.yml          viewer icon, SHA-256
│   ├── aof_strix_server_nov26.yml                  viewer Server header
│   ├── aof_t3mp3st_web_dec26.yml                   T3MP3ST web interface
│   ├── aof_vigolium_workbench_dec26.yml            Vigolium web interface
│   ├── aof_vulnclaw_installed_ui_dec26.yml         VulnClaw Installed Web UI
│   ├── aof_vulnclaw_public_page_dec26.yml          VulnClaw Web Interface
│   ├── aof_vulnerator_ai_web_dec26.yml             Vulnerator AI web interface
│   ├── aof_vulnhunter_body_nov26.yml               VulnHunter body mention
│   ├── aof_vulnhunter_favicon_nov26.yml            VulnHunter favicon
│   ├── aof_vulnhunter_title_nov26.yml              VulnHunter title and body
│   ├── aof_wormxgpt_web_dec26.yml                  WormXGPT web interface
│   ├── aof_xalgorix_nov26.yml                      Xalgorix dashboard title or theme key and favicon
│   ├── 3proxy_admin_title_nov26.yml                3proxy web administration page title
│   ├── aof_z3r0_web_dec26.yml                      Z3r0 web interface
│   ├── aof_zen_ai_pentest_web_dec26.yml            Zen-AI-Pentest web interface
│   ├── arl_web_cert_dec26.yml                      ARL web interface self-signed certificate
│   ├── arl_web_page_dec26.yml                      ARL web interface (资产灯塔系统)
│   ├── beef_imitation_page_dec26.yml               BeEF hook server imitation page (Apache or IIS)
│   ├── beef_login_page_dec26.yml                   BeEF admin login page (active, -probes)
│   ├── bloodhound_login_page_dec26.yml             BloodHound CE login page (active, -probes)
│   ├── bloodhound_redirect_dec26.yml               BloodHound CE root redirect with default security policy
│   ├── burp_collaborator_server_nov26.yml          Burp Collaborator server header
│   ├── burpmcp_ultra_dec26.yml                     BurpMCP-Ultra dashboard
│   ├── chisel_cert_dec26.yml                       Chisel certificate names
│   ├── chisel_server_nov26.yml                     Chisel server, health and version endpoints
│   ├── dnslog_go_echo_fallback_dec26.yml           DNSlog-GO "Echo:" fallback on its web port (active, -probes)
│   ├── dnslog_go_page_dec26.yml                    DNSlog-GO callback logger web interface
│   ├── frp_not_found_page_nov26.yml                frp server not-found page
│   ├── fuxi_page_dec26.yml                         Fuxi web interface
│   ├── goshs_server_header_nov26.yml               goshs server header, with version
│   ├── gowitness_title_nov26.yml                   gowitness report server title
│   ├── hashpass_page_dec26.yml                     Hashpass login title and favicon
│   ├── hashtopolis_title_dec26.yml                 Hashtopolis web interface title
│   ├── hashview_login_dec26.yml                    Hashview login page
│   ├── hetty_title_nov26.yml                       Hetty web interface title
│   ├── hunt3r_page_dec26.yml                       Hunt3r web interface
│   ├── interactsh_body_nov26.yml                   Interactsh server landing page
│   ├── java_chains_favicon_dec26.yml               Java Chains favicon
│   ├── java_chains_page_dec26.yml                  Java Chains web interface
│   ├── jsshell_page_dec26.yml                      JSShell 2.0 web interface
│   ├── kittysploit_graph_explorer_page_dec26.yml   KittySploit Attack Path Explorer web interface
│   ├── lazyhunter_page_dec26.yml                   LazyHunter UI web interface
│   ├── ligolo_ng_cert_nov26.yml                    Ligolo-ng certificate organisation
│   ├── metasploit_login_web_dec26.yml              Metasploit web interface
│   ├── metasploit_pro_setup_title_dec26.yml        Metasploit Pro setup page title
│   ├── mitmproxy_ca_cert_dec26.yml                 mitmproxy CA certificate
│   ├── mitmproxy_proxy_auth_dec26.yml              mitmproxy proxy authentication realm
│   ├── mitmproxy_server_header_nov26.yml           mitmproxy server header, with version
│   ├── mitmproxy_web_ui_dec26.yml                  mitmproxy web interface
│   ├── monrust6_dashboard_dec26.yml                Monrust 6 reconnaissance dashboard
│   ├── nettacker_page_dec26.yml                    OWASP Nettacker web interface
│   ├── nps_error_page_nov26.yml                    nps server error page
│   ├── nps_web_redirect_nov26.yml                  nps web management redirect
│   ├── nukerat_client_favicon_dec26.yml            NukeRat client favicon
│   ├── nukerat_client_page_dec26.yml               NukeRat client interface
│   ├── pentestgpt_web_gnonymous1_dec26.yml         PentestGPT Web frontend (gnonymous1)
│   ├── pwndrop_redirect_nov26.yml                  pwndrop default redirect
│   ├── pywssocks_page_nov26.yml                    Pywssocks server page
│   ├── rengine_default_cert_dec26.yml              reNgine certificate from the shipped .env
│   ├── rengine_login_page_dec26.yml                reNgine login page (active, -probes)
│   ├── responder_smb_nov26.yml                     Responder SMB server GUID
│   ├── reverse_ssh_cert_nov26.yml                  reverse_ssh certificate
│   ├── rogue_jndi_ldap_reference_dec26.yml         Rogue JNDI LDAP payload reference (active, -probes)
│   ├── snitchdns_page_dec26.yml                    SnitchDNS web interface
│   ├── spiderfoot_favicon_nov26.yml                SpiderFoot icon, MurmurHash3
│   ├── spiderfoot_favicon_sha256_nov26.yml         SpiderFoot icon, SHA-256
│   ├── spiderfoot_title_nov26.yml                  SpiderFoot web interface title, with version
│   ├── sqlmap_api_nov26.yml                        sqlmap REST API server
│   ├── sqlmap_api_open_nov26.yml                   sqlmap REST API server of older versions, without credentials
│   ├── steppingstones_login_dec26.yml              Stepping Stones login page
│   ├── subra_page_dec26.yml                        Subra web interface
│   ├── updog_page_nov26.yml                        updog file server page
│   ├── uploadserver_page_nov26.yml                 uploadserver directory listing
│   ├── vigolium_caido_bridge_dec26.yml             Vigolium Caido Bridge health response
│   └── wstunnel_page_nov26.yml                     wstunnel default page and certificate
├── phishing-kit/
│   ├── 365_stealer_public_page_dec26.yml           365-Stealer Web Interface
│   ├── 365stealer_body_nov26.yml                   365-Stealer panel
│   ├── 365stealer_bundled_cert_dec26.yml           365-Stealer Bundled TLS Certificate
│   ├── clickfix_captcha_page_dec26.yml             ClickFix fake CAPTCHA page
│   ├── devilginx_title_nov26.yml                   Devilginx title
│   ├── evilginx3_root_ca_dec26.yml                 Evilginx 3 root CA certificate
│   ├── evilginx_cert_nov26.yml                     Evilginx API certificate organisation
│   ├── evilginx_title_nov26.yml                    Evilginx and evilgophish title
│   ├── fake_chrome_update_page_dec26.yml           Fake Chrome update page hash
│   ├── gophish_cert_nov26.yml                      Gophish admin default certificate
│   ├── gophish_redirect_nov26.yml                  Gophish admin login redirect
│   ├── modlishka_cert_nov26.yml                    Modlishka generated certificate
│   ├── odyssey_fake_homebrew_dec26.yml             Odyssey Stealer fake Homebrew page
│   └── quantum_route_redirect_title_dec26.yml      Quantum Route Redirect admin panel title
├── remote-access/
│   ├── bitvise_ssh_server_banner_dec26.yml         Bitvise SSH Server greeting
│   ├── borealis_local_ca_dec26.yml                 Borealis Internal-Only certificate issuer and leaf organisation
│   ├── borealis_page_dec26.yml                     Borealis title, description and logo path
│   ├── filebrowser_page_nov26.yml                  File Browser title and client configuration
│   ├── glpi_agent_http_page_dec26.yml              GLPI Agent embedded HTTP status page
│   ├── go_mini_rmm_login_dec26.yml                 Go Mini RMM localized login form (opt-in)
│   ├── gotty_server_header_nov26.yml               GoTTY server header
│   ├── guacamole_context_page_dec26.yml            Apache Guacamole application at /guacamole/ (opt-in)
│   ├── guacamole_page_dec26.yml                    Apache Guacamole root-mounted web application
│   ├── komari_favicon_dec26.yml                    Komari stock icon, MurmurHash3
│   ├── komari_page_dec26.yml                       Komari default theme with custom site title support
│   ├── meshcentral_cert_nov26.yml                  MeshCentral generated root certificate
│   ├── meshcentral_favicon_dec26.yml               MeshCentral stock icon, MurmurHash3
│   ├── meshcentral_favicon_sha256_dec26.yml        MeshCentral stock icon, SHA-256
│   ├── meshcentral_title_nov26.yml                 MeshCentral login page title
│   ├── nezha_dashboard_favicon_dec26.yml           Nezha stock icon, MurmurHash3
│   ├── nezha_dashboard_page_dec26.yml              Nezha official public dashboard title and app name
│   ├── opale_page_dec26.yml                        Opale console title, branding path and ticket navigation
│   ├── openuem_console_cert_dec26.yml              OpenUEM console leaf and CA common names
│   ├── openuem_console_favicon_dec26.yml           OpenUEM stock icon, MurmurHash3
│   ├── remotely_favicon_dec26.yml                  Remotely stock icon, MurmurHash3
│   ├── remotely_page_dec26.yml                     Remotely title and application-specific stylesheet
│   ├── rustdesk_pro_console_page_dec26.yml         RustDesk Server Pro root-mounted admin console
│   ├── rustdesk_pro_console_path_dec26.yml         RustDesk Server Pro admin document at /static/index.html (opt-in)
│   ├── shellhub_community_edition_dec26.yml        ShellHub Community runtime configuration (opt-in)
│   ├── shellinabox_title_dec26.yml                 Shell In A Box title or favicon
│   ├── tightvnc_xvnc_java_page_dec26.yml           TightVNC Xvnc Java viewer page
│   ├── ttyd_server_header_nov26.yml                ttyd Server header, with version
│   ├── ultravnc_webviewer_page_dec26.yml           UltraVNC HTML5 WebViewer page
│   ├── websockify_server_header_nov26.yml          websockify Server header, the usual host of noVNC
│   ├── webssh_page_nov26.yml                       WebSSH client page
│   ├── xpra_html5_favicon_dec26.yml                Xpra stock icon, MurmurHash3
│   ├── xpra_html5_page_dec26.yml                   Xpra HTML5 client or connection form
│   └── xpra_server_header_dec26.yml                Xpra HTTP or WebSocket server identifier
├── web-server/
│   ├── caddy_server_header_nov26.yml               Caddy Server header
│   ├── dufs_assets_nov26.yml                       Dufs versioned asset path, with version
│   ├── miniserve_page_nov26.yml                    miniserve internal asset path
│   ├── nginx_default_page_nov26.yml                nginx default welcome page
│   ├── python_http_server_nov26.yml                Python http.server Server header, with Python version
│   ├── tomcat_default_page_nov26.yml               Apache Tomcat default page, with version
│   ├── tor_exit_notice_dec26.yml                   Tor Project exit notice page
│   └── traefik_default_cert_nov26.yml              Traefik default certificate
└── …
```

Create a category folder when its first rule arrives.

## Tags

Besides `category.<category>` and the ATT&CK tags, rules carry plain tags that say what kind of thing a product is. They are free text for filtering, not a controlled list, but use the ones that exist before adding a new one. In `offensive-tool`, where most rules are, these are in use:

| Tag | Used for |
| --- | --- |
| `aof` | Agentic offensive frameworks: AI-driven penetration testing consoles |
| `security-tool` | Every other offensive or dual-use security tool; add one of the tags below |
| `tunnel` | Tunnels and reverse proxies used to reach hosts behind NAT (frp, nps, Chisel, wstunnel, Ligolo-ng) |
| `proxy` | Plain proxy servers (3proxy) |
| `intercepting-proxy` | Proxies that record and replay traffic (mitmproxy, Hetty) |
| `file-server` | Servers for staging payloads and collecting files (goshs, updog, uploadserver, pwndrop) |
| `recon` | Reconnaissance tools with a web interface (SpiderFoot, gowitness) |
| `exploitation` | Exploitation tools with a remote interface (sqlmap API) |
| `oast` | Out-of-band interaction servers (Interactsh, Burp Collaborator) |
| `credential-access` | Tools that capture credentials (Responder) |

## File names

- Lowercase, words separated by underscores, extension `.yml`.
- Name the file after the product or family it identifies: `aof_artex_nov26.yml` for the ARTEX family of agentic offensive frameworks (AOF).
- A variant adds its name to the family's file name: `aof_artex_artex_nov26.yml` for its ARTEX brand. Family and variants then sort next to each other.
- End the name with the month and year of the rule's `date`, as `_<mon><yy>`: `_nov26` for a rule first written in November 2026. The suffix stays when the rule is modified later, so a file name always tells when the rule was written.

## Checklist before a pull request

- [ ] `id` is a fresh UUIDv4. Published ids never change.
- [ ] `status: experimental` for new rules.
- [ ] `author` credits you the way you want: rules are licensed under the [DRL 1.1](../LICENSE.Detection.Rules.md), which requires everyone who shares the rule or reports its matches to keep it.
- [ ] `description` starts with "Detects" and says what the rule matches and where the signal comes from.
- [ ] `references` point to the public source of the hunt.
- [ ] At least one `match` test and one `no_match` test. The negative test should be a near miss (similar title, generic page), not random text.
- [ ] No engine syntax outside `native`. Detection uses taxonomy fields only.
- [ ] A literal `?` or `*` in a value is written `\?` or `\*`: unescaped they are Sigma's wildcards, so `/login?next=` also matches `/loginXnext=`.
- [ ] Baseline probe only, unless the service can't be identified without a custom probe or the rule checks the hash of a file the page loads. Custom probes use GET, HEAD or OPTIONS, no credentials, no payloads, and tests give their responses under `probes`.
- [ ] `confidence` reflects how likely a match is really this service and not something that looks like it.
- [ ] If you ran the query on a search engine, the engine, date and hit count are in the pull request description, not in the rule.
- [ ] Variants link to their family with `related` type `variant-of` and repeat the family's selections.
- [ ] `athar verify -strict rules/` passes. CI runs the same check on every pull request.

Test responses may be minimal samples built from published indicators while a rule is `experimental`. Say so in a comment. A captured response is better: put it under `raw` as received, and `athar verify` derives the fields from it as the scanner does (spec section 9).

## Template

```yaml
title: <Product or family name>
id: <uuidv4>
status: experimental
description: |
  Detects <product> by <the signal the rule matches>. <Where the signal comes
  from, and what does not match.>
references:
  - <public source of the hunt>
author: <Name (@handle)>
date: <YYYY-MM-DD>
tags:
  - category.<category>
target:
  protocol: http
  tls: auto
detection:
  selection_title:
    http.title|contains: '<distinctive title>'
  selection_body:
    http.body|contains: '<distinctive string in the landing page>'
  condition: selection_title and selection_body
identifies:
  product: <Product>
  family: <family-slug>
  category: <category>
confidence: medium
falsepositives:
  - <when a legitimate service would match>
tests:
  - name: <positive case>
    response:
      http.title: '<title>'
      http.body: '... <string> ...'
    expect: match
  - name: <near miss>
    response:
      http.title: '<similar but different title>'
      http.body: '...'
    expect: no_match
native:
  <engine>: '<the query you originally used>'
```

## Editor support

[spec/athar-rule.schema.json](../spec/athar-rule.schema.json) is a JSON Schema of a rule's structure: its keys, their types and the controlled values. Editors that use the YAML language server complete keys and flag typos when a rule starts with this line:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/Athar-HQ/Athar/main/spec/athar-rule.schema.json
```

The schema is informative. It doesn't know the field names, the modifiers, the condition grammar or the tests; `athar verify` checks those, and the [specification](../spec/athar-spec.md) defines the format.
