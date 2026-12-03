# Rules

Each file is one Athar rule describing one network service. The format is defined in [spec/athar-spec.md](../spec/athar-spec.md). To turn a search-engine query into a rule, or to let an AI agent do it, see [AGENTS.md](../AGENTS.md).

## Layout

One folder per category, using the controlled category list from the spec:

```text
rules/
├── ai-infrastructure/
│   ├── chainlit_page_nov26.yml                     Chainlit application, default Open Graph URL
│   ├── chromadb_trace_header_nov26.yml             Chroma server trace header
│   ├── gradio_config_nov26.yml                     Gradio application, with version
│   ├── jupyter_redirect_nov26.yml                  Jupyter server redirect
│   ├── litellm_title_nov26.yml                     LiteLLM proxy API documentation title
│   ├── mlflow_page_nov26.yml                       MLflow tracking server page
│   ├── optuna_dashboard_nov26.yml                  Optuna Dashboard, redirect and probed title
│   ├── phoenix_version_header_nov26.yml            Arize Phoenix version header
│   ├── qdrant_root_nov26.yml                       Qdrant root document, with version
│   ├── streamlit_page_nov26.yml                    Streamlit application shell
│   └── tensorboard_page_nov26.yml                  TensorBoard page
├── c2/
│   ├── adaptixc2_404_page_dec26.yml                AdaptixC2 default 404 page
│   ├── adaptixc2_page_nov26.yml                    AdaptixC2 page
│   ├── ares_server_header_dec26.yml                Ares RAT Server header
│   ├── asyncrat_cert_nov26.yml                     AsyncRAT default server certificate
│   ├── beavertail_download_dec26.yml               BeaverTail /pdown payload download (active, -probes)
│   ├── caldera_title_nov26.yml                     MITRE Caldera web interface title
│   ├── chaos_rat_page_dec26.yml                    CHAOS RAT web page hash
│   ├── cobaltstrike_cert_nov26.yml                 Cobalt Strike default certificates
│   ├── cobaltstrike_cert_sha256_dec26.yml          Cobalt Strike certificate SHA-256 set (21)
│   ├── cobaltstrike_cert_sha256_nov26.yml          Cobalt Strike certificate fingerprints
│   ├── cobaltstrike_profile_certs_dec26.yml        Cobalt Strike malleable profile certificates
│   ├── covenant_cert_nov26.yml                     Covenant default certificate
│   ├── covenant_title_nov26.yml                    Covenant web console title
│   ├── crimsonrat_banner_dec26.yml                 CrimsonRAT command banner
│   ├── cyberc2_title_nov26.yml                     CyberC2 title
│   ├── dcrat_cert_nov26.yml                        DcRat default server certificate
│   ├── dcrat_qwqdanchun_issuer_dec26.yml           DcRat family certificate issuer (qwqdanchun)
│   ├── deimos_page_nov26.yml                       DeimosC2 Go 404 page and example certificate
│   ├── desredteam_favicon_nov26.yml                DesRedTeam favicon
│   ├── desredteam_title_nov26.yml                  DesRedTeam and DesShell title
│   ├── empire_page_dec26.yml                       Empire listener default page hash
│   ├── fpspy_body_dec26.yml                        FPSpy "Million OK !!!!" response
│   ├── geacon_pro_cert_nov26.yml                   Geacon_Pro certificate
│   ├── gh0st_banner_dec26.yml                      Gh0st RAT banner flag
│   ├── hak5_cloud_c2_favicon_nov26.yml             Hak5 Cloud C2 favicon
│   ├── hak5_cloud_c2_page_nov26.yml                Hak5 Cloud C2 page hashes
│   ├── hak5_cloud_c2_title_nov26.yml               Hak5 Cloud C2 title
│   ├── havoc_page_nov26.yml                        Havoc X-Havoc response header
│   ├── hypeagent_cert_nov26.yml                    HypeAgent C2 certificate
│   ├── metasploit_cert_nov26.yml                   Metasploit self-signed CA certificate
│   ├── moobot_page_dec26.yml                       Moobot page hash
│   ├── mythic_cert_nov26.yml                       Mythic certificate organisation
│   ├── mythic_favicon_dec26.yml                    Mythic favicon
│   ├── netsupport_server_header_nov26.yml          NetSupport Gateway server header
│   ├── nighthawk_response_nov26.yml                Nighthawk C2 default response
│   ├── nimplant_server_header_nov26.yml            NimPlant listener server header
│   ├── obsidianstrike_title_nov26.yml              ObsidianStrike C2 title
│   ├── oyster_page_nov26.yml                       Oyster backdoor page hash
│   ├── pantegana_cert_dec26.yml                    Pantegana default certificate
│   ├── pivotc2_body_nov26.yml                      Pivot-C2 response body marker
│   ├── pivotc2_cert_nov26.yml                      Pivot-C2 certificate
│   ├── poshc2_cert_nov26.yml                       PoshC2 default certificate issuer
│   ├── pupy_cert_nov26.yml                         Pupy RAT certificate pattern
│   ├── purerat_cert_nov26.yml                      PureRAT agent certificate
│   ├── pyramid_headers_nov26.yml                   Pyramid C2 default authentication headers
│   ├── quasar_cert_dec26.yml                       QuasarRAT default server CA certificate
│   ├── ransomhub_python_c2_page_nov26.yml          RansomHub Python C2 page
│   ├── rogue_c2_body_nov26.yml                     Rogue C2 page
│   ├── salt_typhoon_ssh_banner_nov26.yml           Salt Typhoon ClosedSSH banner
│   ├── sectoprat_banner_dec26.yml                  SectopRAT encryption status banner
│   ├── sectoprat_http_dec26.yml                    SectopRAT HTTP 404 with wildcard Host header
│   ├── sliver_cert_nov26.yml                       Sliver multiplayer certificate
│   ├── smokedham_page_nov26.yml                    SMOKEDHAM page hashes
│   ├── sovereign_title_nov26.yml                   Sovereign web console title
│   ├── spacex1337_title_nov26.yml                  Space X 1337 C2 login title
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
│   └── vpnbrute_panel_dec26.yml                    VPNBrute panel heading
├── offensive-tool/
│   ├── aof_ai_infra_guard_favicon_nov26.yml        AI-Infra-Guard favicon
│   ├── aof_ai_infra_guard_page_nov26.yml           AI-Infra-Guard web console page
│   ├── aof_aida_nov26.yml                          AIDA dashboard title
│   ├── aof_artex_nov26.yml                         family rule
│   ├── aof_artex_antifox_nov26.yml                 AntiFox variant
│   ├── aof_artex_antifox_favicon_nov26.yml         AntiFox favicon, MurmurHash3
│   ├── aof_artex_antifox_favicon_sha256_nov26.yml  AntiFox favicon, SHA-256
│   ├── aof_artex_artex_favicon_nov26.yml           ARTEX favicon
│   ├── aof_artex_artex_nov26.yml                   ARTEX variant
│   ├── aof_artex_basic_auth_nov26.yml              ARTEX behind Basic auth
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
│   ├── aof_bugtraceai_nov26.yml                    BugTraceAI-WEB dashboard title
│   ├── aof_cairn_nov26.yml                         console title of the Cairn fork CL-STA-1238 used
│   ├── aof_cairn_body_nov26.yml                    Cairn upstream console
│   ├── aof_cairn_cert_nov26.yml                    the fork's certificate, common name
│   ├── aof_cairn_cert_org_nov26.yml                the fork's certificate, organisation
│   ├── aof_cyber_harness_nov26.yml                 cyber-harness workbench title and theme key
│   ├── aof_cyberstrikeai_nov26.yml                 CyberStrikeAI title
│   ├── aof_cyberstrikeai_cert_nov26.yml            default certificate
│   ├── aof_cyberstrikeai_favicon_nov26.yml         favicon, MurmurHash3
│   ├── aof_cyberstrikeai_favicon_sha256_nov26.yml  favicon, SHA-256
│   ├── aof_cyberstrikeai_wordmark_nov26.yml        wordmark in the classic interface
│   ├── aof_decepticon_nov26.yml                    Decepticon legacy dashboard title
│   ├── aof_deepaudit_nov26.yml                     DeepAudit title
│   ├── aof_deepaudit_favicon_nov26.yml             favicon, MurmurHash3
│   ├── aof_deepaudit_favicon_sha256_nov26.yml      favicon, SHA-256
│   ├── aof_luan1aoagent_nov26.yml                  LuaN1aoAgent workbench title
│   ├── aof_mergen_mcp_nov26.yml                    Mergen MCP dashboard title
│   ├── aof_nyxstrike_nov26.yml                     NyxStrike dashboard title
│   ├── aof_open_kritt_nov26.yml                    open-kritt workspace title
│   ├── aof_pentagi_cert_nov26.yml                  default certificate, issuer
│   ├── aof_pentagi_cert_san_nov26.yml              default certificate, DNS name
│   ├── aof_pentagi_favicon_nov26.yml               favicons, MurmurHash3
│   ├── aof_pentagi_favicon_sha256_nov26.yml        favicons, SHA-256
│   ├── aof_pentestcode_nov26.yml                   PentestCode web interface title
│   ├── aof_redamon_nov26.yml                       RedAmon title
│   ├── aof_redamon_favicon_nov26.yml               favicons, MurmurHash3
│   ├── aof_redamon_favicon_sha256_nov26.yml        favicons, SHA-256
│   ├── aof_redcell_nov26.yml                       RedCell console title
│   ├── aof_strix_nov26.yml                         Strix results viewer title
│   ├── aof_strix_favicon_nov26.yml                 viewer icon, MurmurHash3
│   ├── aof_strix_favicon_sha256_nov26.yml          viewer icon, SHA-256
│   ├── aof_strix_server_nov26.yml                  viewer Server header
│   ├── aof_vulnhunter_body_nov26.yml               VulnHunter body mention
│   ├── aof_vulnhunter_favicon_nov26.yml            VulnHunter favicon
│   ├── aof_vulnhunter_title_nov26.yml              VulnHunter title and body
│   ├── aof_xalgorix_nov26.yml                      Xalgorix dashboard title
│   ├── 3proxy_admin_title_nov26.yml                3proxy web administration page title
│   ├── burp_collaborator_server_nov26.yml          Burp Collaborator server header
│   ├── chisel_cert_dec26.yml                       Chisel certificate names
│   ├── chisel_server_nov26.yml                     Chisel server, health and version endpoints
│   ├── frp_not_found_page_nov26.yml                frp server not-found page
│   ├── goshs_server_header_nov26.yml               goshs server header, with version
│   ├── gowitness_title_nov26.yml                   gowitness report server title
│   ├── hashtopolis_title_dec26.yml                 Hashtopolis web interface title
│   ├── hetty_title_nov26.yml                       Hetty web interface title
│   ├── interactsh_body_nov26.yml                   Interactsh server landing page
│   ├── java_chains_page_dec26.yml                  Java Chains web interface
│   ├── ligolo_ng_cert_nov26.yml                    Ligolo-ng certificate organisation
│   ├── metasploit_pro_setup_title_dec26.yml        Metasploit Pro setup page title
│   ├── mitmproxy_ca_cert_dec26.yml                 mitmproxy CA certificate
│   ├── mitmproxy_proxy_auth_dec26.yml              mitmproxy proxy authentication realm
│   ├── mitmproxy_server_header_nov26.yml           mitmproxy server header, with version
│   ├── mitmproxy_web_ui_dec26.yml                  mitmproxy web interface
│   ├── nps_error_page_nov26.yml                    nps server error page
│   ├── nps_web_redirect_nov26.yml                  nps web management redirect
│   ├── pwndrop_redirect_nov26.yml                  pwndrop default redirect
│   ├── pywssocks_page_nov26.yml                    Pywssocks server page
│   ├── responder_smb_nov26.yml                     Responder SMB server GUID
│   ├── reverse_ssh_cert_nov26.yml                  reverse_ssh certificate
│   ├── spiderfoot_favicon_nov26.yml                SpiderFoot icon, MurmurHash3
│   ├── spiderfoot_favicon_sha256_nov26.yml         SpiderFoot icon, SHA-256
│   ├── spiderfoot_title_nov26.yml                  SpiderFoot web interface title, with version
│   ├── sqlmap_api_nov26.yml                        sqlmap REST API server
│   ├── sqlmap_api_open_nov26.yml                   sqlmap REST API server of older versions, without credentials
│   ├── updog_page_nov26.yml                        updog file server page
│   ├── uploadserver_page_nov26.yml                 uploadserver directory listing
│   └── wstunnel_page_nov26.yml                     wstunnel default page and certificate
├── phishing-kit/
│   ├── 365stealer_body_nov26.yml                   365-Stealer panel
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
│   ├── filebrowser_page_nov26.yml                  File Browser title and client configuration
│   ├── gotty_server_header_nov26.yml               GoTTY server header
│   ├── meshcentral_cert_nov26.yml                  MeshCentral generated root certificate
│   ├── meshcentral_title_nov26.yml                 MeshCentral login page title
│   ├── shellinabox_title_dec26.yml                 Shell In A Box title or favicon
│   ├── ttyd_server_header_nov26.yml                ttyd Server header, with version
│   ├── websockify_server_header_nov26.yml          websockify Server header, the usual host of noVNC
│   └── webssh_page_nov26.yml                       WebSSH client page
├── web-server/
│   ├── caddy_server_header_nov26.yml               Caddy Server header
│   ├── dufs_assets_nov26.yml                       Dufs versioned asset path, with version
│   ├── miniserve_page_nov26.yml                    miniserve internal asset path
│   ├── nginx_default_page_nov26.yml                nginx default welcome page
│   ├── python_http_server_nov26.yml                Python http.server Server header, with Python version
│   ├── tomcat_default_page_nov26.yml               Apache Tomcat default page, with version
│   └── traefik_default_cert_nov26.yml              Traefik default certificate
└── …
```

Create a category folder when its first rule arrives.

## File names

- Lowercase, words separated by underscores, extension `.yml`.
- Name the file after the product or family it identifies: `aof_artex_nov26.yml` for the ARTEX family of agentic offensive frameworks (AOF).
- A variant adds its name to the family's file name: `aof_artex_artex_nov26.yml` for its ARTEX brand. Family and variants then sort next to each other.
- End the name with the month and year of the rule's `date`, as `_<mon><yy>`: `_nov26` for a rule first written in November 2026. The suffix stays when the rule is modified later, so a file name always tells when the rule was written.

## Checklist before a pull request

- [ ] `id` is a fresh UUIDv4. Published ids never change.
- [ ] `status: experimental` for new rules.
- [ ] `author` credits you the way you want: rules are licensed under the [DRL 1.1](../LICENSE.Detection.Rules.md), which requires everyone who shares the rule or reports its matches to keep it.
- [ ] `references` point to the public source of the hunt.
- [ ] At least one `match` test and one `no_match` test. The negative test should be a near miss (similar title, generic page), not random text.
- [ ] No engine syntax outside `native`. Detection uses taxonomy fields only.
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
  <What the service is and why the fingerprint works.>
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
