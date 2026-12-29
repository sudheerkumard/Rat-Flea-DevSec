# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Built-in lightweight SAST, IaC and AI-BOM rules (offline fallback / demo).

Production deployments run Semgrep (SAST), Checkov/Trivy (IaC) and these rules together;
results are de-duplicated by fingerprint.
"""
import os
import re

_LIT = r"""(?:'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")"""   # a complete string literal (no concatenation/template)
SAST = [
    ("RF-SAST-001", r"(?is)execute\(\s*(?:f[\"']\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"']*\{\s*(?:request|user|input|params|arg|data|payload|value|id\w*|oid)\w*|[\"'][^\"']*[\"']\s*(?:\+|%)\s*(?:request|user|input|params|arg|data|payload|value|id\w*|oid)\w*|[\"']\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"']*[\"']\.format\s*\()", "SQL injection: query built from untrusted input", "critical", "CWE-89", (".py",)),
    ("RF-SAST-002", r"\b(eval|exec)\s*\(\s*(request|input|req\.|params)", "Code injection via eval/exec on user input", "critical", "CWE-95", (".py", ".js", ".ts")),
    ("RF-SAST-003", r"subprocess\.\w+\(.*shell\s*=\s*True|os\.system\(", "OS command injection risk (shell=True / os.system)", "high", "CWE-78", (".py",)),
    ("RF-SAST-004", r"(?i)verify\s*=\s*False|rejectUnauthorized\s*:\s*false", "TLS certificate validation disabled", "high", "CWE-295", (".py", ".js", ".ts")),
    ("RF-SAST-005", r"(?i)hashlib\.(md5|sha1)\(|createHash\(['\"](md5|sha1)", "Weak hash algorithm", "medium", "CWE-327", (".py", ".js", ".ts")),
    ("RF-SAST-006", r"pickle\.loads?\(|yaml\.load\((?!.*Loader=yaml\.SafeLoader)", "Insecure deserialisation", "high", "CWE-502", (".py",)),
    ("RF-SAST-007", r"\.innerHTML\s*=|dangerouslySetInnerHTML", "DOM XSS sink", "medium", "CWE-79", (".js", ".ts", ".jsx", ".tsx")),
    ("RF-SAST-008", r"(?i)app\.run\(.*debug\s*=\s*True", "Debug mode enabled in production server", "medium", "CWE-489", (".py",)),
    ("RF-SAST-009", r"(?i)jwt\.decode\(.*verify_signature['\"]?\s*:\s*False|algorithms['\"]?\s*[=:]\s*\[\s*['\"]none", "JWT signature verification disabled", "critical", "CWE-347", (".py", ".js", ".ts")),
    ("RF-SAST-010", r"urllib\.request\.urlopen\(\s*(?![\"'])[\w.\[\]\"']+", "URL opened from a variable: SSRF and file:// access risk", "medium", "CWE-918", (".py",)),
    ("RF-SAST-011", r"\b(requests|httpx)\.(get|post|put|patch|delete|head|request|stream)\(\s*(?![\"'])(?!method=)[a-z_][\w.]*\s*[,)]", "Outbound request to a variable URL: validate scheme and host (SSRF)", "low", "CWE-918", (".py",)),
    ("RF-SAST-012", r"(?i)\bhost\s*=\s*['\"]0\.0\.0\.0['\"]|\.bind\(\s*\(\s*['\"](0\.0\.0\.0)?['\"]", "Service binds to all network interfaces", "low", "CWE-605", (".py",)),
    ("RF-SAST-013", r"tempfile\.mktemp\(", "Insecure temporary file (race condition)", "medium", "CWE-377", (".py",)),
    ("RF-SAST-014", r"(?i)(token|secret|password|nonce|salt|otp|key)\w*\s*=.*\brandom\.(random|randint|choice|choices|getrandbits|randrange)\(", "Predictable random values used for a security token", "medium", "CWE-338", (".py",)),
    ("RF-SAST-015", r"lxml\.etree\.(parse|fromstring|XML)\(|etree\.XMLParser\((?![^)]*resolve_entities\s*=\s*False)", "XML parsed with external entities enabled (XXE)", "medium", "CWE-611", (".py",)),
    ("RF-SAST-016", r"(?i)allow_origins\s*=\s*\[\s*['\"]\*['\"]", "CORS allows any origin", "low", "CWE-942", (".py",)),
    ("RF-SAST-017", r"\b(eval|new\s+Function)\s*\(\s*(?![\"'`])", "Dynamic code evaluation", "high", "CWE-95", (".js", ".ts", ".jsx", ".tsx")),
    ("RF-SAST-018", r"((?:child_process|childProcess|cp|child)\.|(?<![.\w]))(exec|execSync)\(\s*(`[^`]*\$\{|[^,)`'\"]*\+|['\"][^'\"]*['\"]\s*\+)", "OS command built from variables (command injection)", "high", "CWE-78", (".js", ".ts", ".mjs", ".cjs")),
    # only when the HTML is built from variables: a constant string literal cannot carry attacker input
    ("RF-SAST-019", r"document\.write\(\s*(?=\S)(?!" + _LIT + r"\s*\))|\.outerHTML\s*=\s*(?=\S)(?!" + _LIT + r"\s*;?\s*$)|"
                    r"insertAdjacentHTML\(\s*" + _LIT + r"\s*,\s*(?=\S)(?!" + _LIT + r"\s*\))", "DOM XSS sink", "medium", "CWE-79", (".js", ".ts", ".jsx", ".tsx", ".html")),
    ("RF-SAST-020", r"(?i)(DEBUG|debug)\s*=\s*True\b(?!.*#.*test)", "Debug mode enabled", "low", "CWE-489", ("settings.py", "config.py")),
    # ── Java / Kotlin ──
    ("RF-SAST-021", r"\.(executeQuery|executeUpdate|execute|prepareStatement|createQuery|createNativeQuery)\(\s*\"[^\"]*\"\s*\+\s*\w", "SQL query built by string concatenation", "high", "CWE-89", (".java", ".kt")),
    ("RF-SAST-022", r"Runtime\.getRuntime\(\)\.exec\(\s*(\"[^\"]*\"\s*\+|[a-z]\w*\s*\))|new\s+ProcessBuilder\(\s*\"(sh|bash|cmd(\.exe)?)\"\s*,\s*\"(-c|/c)\"\s*,\s*(?!\")", "OS command built from variables", "high", "CWE-78", (".java", ".kt")),
    ("RF-SAST-023", r"new\s+(?:[\w.]+\.)?ObjectInputStream\(|\bXMLDecoder\(|enableDefaultTyping\(\)|activateDefaultTyping\(", "Unsafe Java deserialisation", "high", "CWE-502", (".java", ".kt")),
    ("RF-SAST-024", r"MessageDigest\.getInstance\(\s*\"(MD5|SHA-?1)\"|Cipher\.getInstance\(\s*\"(DES|RC4|AES/ECB|DESede)[^\"]*\"", "Weak cryptographic algorithm", "medium", "CWE-327", (".java", ".kt")),
    ("RF-SAST-025", r"(?s)checkServerTrusted\([^)]*\)\s*(throws\s+\w+\s*)?\{\s*\}|setHostnameVerifier\(\s*\(?[^)]*\)?\s*->\s*true|ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier", "TLS certificate or hostname verification disabled", "high", "CWE-295", (".java", ".kt")),
    ("RF-SAST-026", r"\.setFeature\(\s*\"http://apache\.org/xml/features/disallow-doctype-decl\"\s*,\s*false|XMLInputFactory\.SUPPORT_DTD\s*,\s*true", "XML parser allows external entities (XXE)", "high", "CWE-611", (".java", ".kt")),
    # ── Cross-language: regular-expression denial of service, framework protections switched off ──
    ("RF-SAST-041", r"""(?:re\.(?:compile|match|search|fullmatch|sub|findall|finditer|split)\(\s*r?|Pattern\.(?:compile|matches)\(\s*|new\s+RegExp\(\s*|new\s+Regex\(\s*@?|Regex\.(?:IsMatch|Match|Replace)\([^,]+,\s*@?|regexp\.MustCompile\(\s*|[=(,:]\s*)(?:["'`/])[^"'`\n]{0,200}?\((?:\?:)?(?:\\[sSwWdD.]|\.|\[[^\]\n]{1,30}\]|\w)[+*](?:\\[sSwWdD]\??)?\)[+*{]""", "Regular expression with nested quantifiers (ReDoS)", "medium", "CWE-1333", (".js", ".ts", ".py", ".java", ".cs", ".rb", ".php", ".go")),  # ratflea:ignore[RF-SAST-041] -- rule definition
    ("RF-SAST-042", r"\.csrf\(\)\.disable\(\)|csrf\(\s*(AbstractHttpConfigurer::disable|c\s*->\s*c\.disable\(\))\s*\)|@csrf_exempt|WTF_CSRF_ENABLED\s*=\s*False|\[IgnoreAntiforgeryToken\]|protect_from_forgery\s+with:\s*:null_session|skip_before_action\s+:verify_authenticity_token", "Cross-site request forgery protection disabled", "medium", "CWE-352", (".java", ".kt", ".py", ".cs", ".rb")),  # ratflea:ignore[RF-SAST-042] -- rule definition
    ("RF-SAST-043", r"""allowedOrigins\(\s*"\*"\s*\)|@CrossOrigin\(\s*(origins\s*=\s*)?"\*"|Access-Control-Allow-Origin["']?\s*[,:]\s*["']\*["']|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|CORS_ALLOW_ALL_ORIGINS\s*=\s*True|AllowAnyOrigin\(\)|origin\s*:\s*(true|["']\*["'])\s*,\s*credentials\s*:\s*true""", "CORS allows any origin", "medium", "CWE-942", (".java", ".kt", ".py", ".cs", ".js", ".ts", ".rb", ".php", ".go")),
    ("RF-SAST-044", r"\|\s*safe\b|\{%\s*autoescape\s+(off|false)\s*%\}|\bmark_safe\(|Markup\(\s*f?[\"']?[^)]*\+|<%-\s*(?!include)|\{\{\{[^}]+\}\}\}|\bv-html\s*=|dangerouslySetInnerHTML|\[innerHTML\]\s*=|bypassSecurityTrust(Html|Script|Url|ResourceUrl)\(|@Html\.Raw\(|th:utext\s*=|<%=\s*raw\b|\.html_safe\b", "Output rendered without HTML escaping", "medium", "CWE-79", (".html", ".htm", ".jinja", ".jinja2", ".j2", ".ejs", ".hbs", ".handlebars", ".mustache", ".vue", ".jsx", ".tsx", ".cshtml", ".razor", ".erb", ".twig")),
    ("RF-SAST-045", r"""(?i)(SECRET_KEY|JWT_SECRET|SESSION_SECRET|app\.secret_key|signingKey|jwt\.secret)\s*[:=]\s*["'][^"'\s]{6,}["']""", "Signing secret hard-coded in source", "high", "CWE-798", (".py", ".js", ".ts", ".java", ".kt", ".cs", ".rb", ".php", ".go", ".yml", ".yaml", ".properties")),
    ("RF-SAST-046", r"(?i)\.permitAll\(\)\s*\.\s*anyRequest|anyRequest\(\)\s*\.\s*permitAll\(\)|\[AllowAnonymous\]\s*$|AUTH_DISABLED\s*=\s*True", "Every request allowed without authentication", "medium", "CWE-306", (".java", ".kt", ".cs", ".py")),
    ("RF-SAST-047", r"(?i)\b(ssl_verify|verify_ssl|strictSSL|verify_peer)\s*[:=]\s*(false|0)\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|CURLOPT_SSL_VERIFYPEER\s*,\s*(false|0)|OpenSSL::SSL::VERIFY_NONE", "TLS certificate verification disabled", "high", "CWE-295", (".py", ".js", ".ts", ".php", ".rb")),  # ratflea:ignore[RF-SAST-047] -- rule definition
    # ── Go ──
    ("RF-SAST-027", r"\.(Query|QueryRow|Exec|QueryContext|ExecContext)\(\s*(ctx\s*,\s*)?(fmt\.Sprintf\(|\"[^\"]*\"\s*\+)", "SQL query built with Sprintf or concatenation", "high", "CWE-89", (".go",)),
    ("RF-SAST-028", r"exec\.Command(Context)?\(\s*(ctx\s*,\s*)?\"(sh|bash|cmd)\"\s*,\s*\"(-c|/c)\"\s*,\s*(?!\"[^\"]*\"\s*\))", "Shell command built from variables", "high", "CWE-78", (".go",)),
    ("RF-SAST-029", r"InsecureSkipVerify\s*:\s*true", "TLS certificate verification disabled", "high", "CWE-295", (".go",)),
    ("RF-SAST-030", r"\b(md5|sha1)\.(New|Sum)\(|\bdes\.NewCipher\(|\brc4\.NewCipher\(", "Weak cryptographic algorithm", "medium", "CWE-327", (".go",)),
    # ── C# / .NET ──
    ("RF-SAST-031", r"new\s+SqlCommand\(\s*(\$\"[^\"]*\{|\"[^\"]*\"\s*\+)|\.(FromSqlRaw|ExecuteSqlRaw)\(\s*(\$\"[^\"]*\{|\"[^\"]*\"\s*\+)", "SQL query built from interpolated input", "high", "CWE-89", (".cs",)),
    ("RF-SAST-032", r"\bBinaryFormatter\b|\bNetDataContractSerializer\b|\bLosFormatter\b|TypeNameHandling\s*=\s*TypeNameHandling\.(All|Objects|Auto)", "Unsafe .NET deserialisation", "high", "CWE-502", (".cs",)),
    ("RF-SAST-033", r"ServerCertificateValidationCallback\s*(\+?=)\s*(\([^)]*\)|\w+)\s*=>\s*true|ServerCertificateCustomValidationCallback\s*=\s*(\([^)]*\)|\w+)\s*=>\s*true|DangerousAcceptAnyServerCertificateValidator", "TLS certificate verification disabled", "high", "CWE-295", (".cs",)),
    ("RF-SAST-034", r"Process\.Start\(\s*(\$\"[^\"]*\{|\"(cmd(\.exe)?|/bin/sh|bash|powershell(\.exe)?)\"\s*,\s*(\$\"|\"[^\"]*\"\s*\+|[a-z]\w*\s*\)))", "OS command built from variables", "high", "CWE-78", (".cs",)),
    # ── PHP ──
    ("RF-SAST-035", r"(mysqli_query|mysql_query|->query|->exec)\s*\([^;]*\$_(GET|POST|REQUEST|COOKIE)", "SQL query built from request input", "critical", "CWE-89", (".php",)),
    ("RF-SAST-036", r"\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\([^;]*\$_(GET|POST|REQUEST|COOKIE)", "OS command built from request input", "critical", "CWE-78", (".php",)),
    ("RF-SAST-037", r"\b(eval|assert|create_function)\s*\([^;]*\$_(GET|POST|REQUEST|COOKIE)|\bunserialize\s*\([^;]*\$_(GET|POST|REQUEST|COOKIE)", "Code execution or deserialisation from request input", "critical", "CWE-94", (".php",)),
    ("RF-SAST-038", r"\b(include|require)(_once)?\s*\(?\s*[^;]*\$_(GET|POST|REQUEST|COOKIE)", "File inclusion from request input", "critical", "CWE-98", (".php",)),
    # ── Ruby ──
    ("RF-SAST-039", r"\.(where|find_by_sql|order|pluck)\(\s*\"[^\"]*#\{[^}]*params", "SQL fragment built from params", "high", "CWE-89", (".rb",)),
    ("RF-SAST-040", r"\b(system|exec|spawn|%x|`)[\(\s]*[^)\n]*#\{[^}]*params|YAML\.load\(\s*params|Marshal\.load\(", "Command, YAML or Marshal input from params", "high", "CWE-78", (".rb",)),
    # native, mobile and shell code (fallbacks for the Opengrep rule packs)
    ("RF-SAST-048", r"\b(gets|strcpy|strcat|sprintf|vsprintf)\s*\(", "Unbounded buffer copy (overflow risk)", "high", "CWE-120", (".c", ".cc", ".cpp", ".h", ".hpp")),
    ("RF-SAST-049", r"\b(system|popen)\s*\(\s*[A-Za-z_]\w*\s*[,)]", "Shell command built at run time", "high", "CWE-78", (".c", ".cc", ".cpp")),
    ("RF-SAST-050", r"SSL_VERIFY_NONE|CURLOPT_SSL_VERIFY(PEER|HOST)\s*,\s*0", "TLS peer verification disabled", "high", "CWE-295", (".c", ".cc", ".cpp", ".h")),
    ("RF-SAST-051", r"addJavascriptInterface\(|allowFileAccess\s*=\s*true|setAllowFileAccess\(true\)|MODE_WORLD_(READABLE|WRITEABLE)", "Unsafe Android WebView or storage setting", "medium", "CWE-749", (".kt", ".java")),
    ("RF-SAST-052", r"Cipher\.getInstance\(\"(DES|RC4|AES/ECB|AES\")|MessageDigest\.getInstance\(\"(MD5|SHA-?1)\"\)", "Weak cryptographic algorithm", "medium", "CWE-327", (".kt", ".scala")),
    ("RF-SAST-053", r"kSecAttrAccessibleAlways|Insecure\.(MD5|SHA1)|CC_MD5\(|completionHandler\(\s*\.useCredential\s*,\s*URLCredential\(\s*trust:", "Insecure iOS crypto, keychain or TLS trust", "high", "CWE-295", (".swift",)),
    ("RF-SAST-054", r"danger_accept_invalid_(certs|hostnames)\(true\)|SslVerifyMode::NONE", "TLS verification disabled", "high", "CWE-295", (".rs",)),
    ("RF-SAST-055", r"\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh\b|\bcurl\b[^\n]*\s(-k|--insecure)\b|--no-check-certificate", "Unverified download or script piped to a shell", "medium", "CWE-494", (".sh", ".bash")),
    # numeric, bounds and math bugs (off-by-one, divide-by-zero, modulo bias, decimal precision, integer overflow)
    ("RF-SAST-056", r"for\s*\([^;]*;\s*\w+\s*<=\s*[\w.]+\.(length|size|count|length\(\))\s*;|range\(\s*len\([^)]+\)\s*\+\s*1\s*\)", "Loop bound uses <= length: off-by-one access or out-of-range index", "medium", "CWE-193", (".py", ".js", ".ts", ".java", ".kt", ".c", ".cpp", ".cs")),
    ("RF-SAST-057", r"(?:/|%)\s*(?:int|float|Decimal)\(\s*(?:request\.|req\.|params|input\(|\$_(GET|POST|REQUEST|COOKIE)|\w+\.query_params)", "Division or modulo by a request-derived number: check for zero first", "medium", "CWE-369", (".py", ".js", ".ts", ".java", ".cs", ".php")),
    ("RF-SAST-058", r"\brandom\.(?:randint|randrange|random)\([^)]*\)\s*%\s*\w+|getrandbits\([^)]*\)\s*%\s*\w+|Math\.random\(\)\s*\*\s*[^;%\n]+\s*%\s*\w+", "Modulo on a random number: modulo bias; use a uniform range helper", "low", "CWE-338", (".py", ".js", ".ts", ".java")),
    ("RF-SAST-059", r"Decimal\(\s*(?:\d+\.\d+|float\()|new\s+BigDecimal\(\s*\d+\.\d+\s*\)|BigDecimal\.valueOf\(\s*\d+\.\d+\s*\)|new\s+decimal\(\s*\d+\.\d+", "Decimal built from a floating-point value: rounding error; use a string or integer units", "low", "CWE-681", (".py", ".java", ".kt", ".cs")),
    ("RF-SAST-060", r"\b(?:malloc|realloc|alloca)\(\s*[^;\n]*\*\s*[A-Za-z_]\w*", "Allocation size multiplies a variable: check for integer overflow before allocating", "medium", "CWE-190", (".c", ".cc", ".cpp", ".h", ".hpp")),
    # request data reaching a dangerous call without a variable-name assumption; one source line at a time, so a call split over
    # several lines or fed through an intermediate variable needs the data-flow engine (Semgrep rule pack) instead
    ("RF-SAST-061", r"""(?i)\.(?:execute|executemany|executescript|raw|extra)\(\s*(?:f(?:"[^"\n]*\b(?:select|insert|update|delete)\b[^"\n]*\{|'[^'\n]*\b(?:select|insert|update|delete)\b[^'\n]*\{)|(?:"[^"\n]*\b(?:select|insert|update|delete)\b[^"\n]*"|'[^'\n]*\b(?:select|insert|update|delete)\b[^'\n]*')\s*(?:\+|%\s*[\w(]|\.format\())""", "SQL query built from variables (use query parameters)", "high", "CWE-89", (".py",)),
    ("RF-SAST-062", r"""(?i)\.(?:query|execute|run|all|get|raw)\(\s*(?:`[^`\n]*\b(?:select|insert|update|delete)\b[^`\n]*\$\{|"[^"\n]*\b(?:select|insert|update|delete)\b[^"\n]*"\s*\+|'[^'\n]*\b(?:select|insert|update|delete)\b[^'\n]*'\s*\+)""", "SQL query built from variables (use query parameters)", "high", "CWE-89", (".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx")),
    ("RF-SAST-063", r"\b(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|sendFile|unlink|unlinkSync|readdir|readdirSync)\(\s*(?:[^,)\n]*\breq(?:uest)?\.(?:query|params|body)\b|(?:path\.)?(?:join|resolve)\([^)\n]*\breq(?:uest)?\.(?:query|params|body)\b)", "File path taken from request data (path traversal)", "high", "CWE-22", (".js", ".ts", ".mjs", ".cjs")),
    ("RF-SAST-064", r"\b(?:open|send_file|send_from_directory|FileResponse)\(\s*[^,)\n]*\brequest\.(?:args|GET|POST|form|values|json|data|query_params|path_params)\b", "File path taken from request data (path traversal)", "high", "CWE-22", (".py",)),
    ("RF-SAST-065", r"\bres\.redirect\(\s*(?:\d{3}\s*,\s*)?[^,)\n]*\breq(?:uest)?\.(?:query|params|body)\b", "Redirect to a location taken from request data (open redirect)", "medium", "CWE-601", (".js", ".ts", ".mjs", ".cjs")),
    ("RF-SAST-066", r"\b(?:redirect|HttpResponseRedirect|RedirectResponse)\(\s*[^,)\n]*\brequest\.(?:args|GET|POST|form|values|json|query_params)\b", "Redirect to a location taken from request data (open redirect)", "medium", "CWE-601", (".py",)),
    ("RF-SAST-067", r"(?<![.\w])(?:eval|exec)\(\s*(?![\"'(\[{])[A-Za-z_]\w*\s*[,)]", "Dynamic code evaluation of a variable", "high", "CWE-95", (".py",)),
    # ---- Sector rules (run natively, no external tool): OT/ICS & energy, IoT/IIoT, fintech/PCI, healthcare ----
    # Grounded in OT:ICEFALL / IEC 62443 / IEC 62351 (OT), PCI DSS (fintech), HIPAA + HL7/DICOM/FHIR security (health).
    ("RF-OT-001", r"""(?i)dnp3\w*.{0,40}(secure[_-]?auth\w*|sav[25]|authentication)\s*[=:]\s*(0|false|off|no|none|disabled)""", "DNP3 configured without Secure Authentication", "high", "CWE-306", (".cfg", ".conf", ".ini", ".xml", ".json", ".yaml", ".yml", ".toml", ".properties", ".py", ".c", ".cpp", ".cs")),
    ("RF-OT-002", r"""(?i)(modbus|ethernet[_/-]?ip|s7comm|profinet)\w*.{0,40}(tls|ssl|encrypt\w*|secure)\s*[=:]\s*(0|false|off|no|none|disabled)""", "Industrial protocol with transport security disabled", "high", "CWE-319", (".cfg", ".conf", ".ini", ".xml", ".json", ".yaml", ".yml", ".toml", ".properties", ".py", ".c", ".cpp", ".cs")),
    ("RF-OT-003", r"""(?i)(iec[_-]?61850|goose|sampled[_-]?values|\bmms\b).{0,40}(iec[_-]?62351|auth\w*|signature|encrypt\w*|security)\s*[=:]\s*(0|false|off|no|none|disabled)""", "IEC 61850 (GOOSE/MMS) without IEC 62351 security", "high", "CWE-306", (".cfg", ".conf", ".ini", ".xml", ".scd", ".cid", ".icd", ".yaml", ".yml")),
    ("RF-OT-004", r"""(?i)(firmware|ota|image)\w*.{0,30}(verif\w*|signatur\w*|signed|checksum|integrity)\s*[=:]\s*(0|false|off|no|none|disabled|skip)""", "Insecure firmware/OTA update: signature or integrity check disabled", "high", "CWE-494", (".cfg", ".conf", ".ini", ".json", ".yaml", ".yml", ".toml", ".py", ".c", ".cpp", ".cs", ".sh")),
    ("RF-OT-005", r"""(?i)(securitypolicy|security[_-]?mode|messagesecuritymode)\s*[=:]\s*["']?#?none\b|opc\.?ua.{0,30}security\s*[=:]\s*["']?none""", "OPC UA security policy set to None (no encryption or signing)", "high", "CWE-319", (".cfg", ".conf", ".ini", ".xml", ".json", ".yaml", ".yml", ".py", ".cs", ".c", ".cpp")),
    ("RF-IOT-001", r"""(?i)(?:\btelnet(d|_enabled?|_server)?\s*[=:]\s*(1|true|on|yes|enabled)|(enable|start)[_ -]?telnet\b)""", "Telnet service enabled (plaintext remote access)", "high", "CWE-319", (".cfg", ".conf", ".ini", ".json", ".yaml", ".yml", ".env", ".sh", ".txt", ".properties")),
    ("RF-IOT-002", r"""(?i)\b(admin|root|user)\s*[:=]\s*["']?(admin|root|password|pass|1234|12345|123456|default|changeme)["']?\s*$""", "Default or hardcoded device credentials", "high", "CWE-1392", (".cfg", ".conf", ".ini", ".json", ".yaml", ".yml", ".env", ".properties", ".txt")),
    ("RF-IOT-003", r"""(?i)\bcoap://|\bmqtt://|allow[_-]?anonymous\s*[=:]?\s*(true|1|yes)""", "Unencrypted IoT transport (coap:// / mqtt:// / anonymous broker)", "medium", "CWE-319", (".cfg", ".conf", ".ini", ".json", ".yaml", ".yml", ".env", ".py", ".js", ".ts", ".c", ".cpp", ".ino")),
    ("RF-IOT-004", r"""(?i)(uart|serial|debug)[_-]?(console|shell|port)\s*[=:]\s*(1|true|on|yes|enabled)""", "Debug/serial console left enabled on device", "medium", "CWE-489", (".cfg", ".conf", ".ini", ".json", ".yaml", ".yml", ".dts", ".dtsi")),
    ("RF-FIN-001", r"""(?i)\b(cvv2?|cvc2?|cav2|card[_-]?(security|verification)[_-]?(code|value|number)|csc)\b\s*[=:]""", "Storing card verification value (CVV/CVC) violates PCI DSS", "high", "CWE-312", (".py", ".js", ".ts", ".java", ".go", ".rb", ".php", ".cs", ".sql", ".json", ".yaml", ".yml")),
    ("RF-FIN-002", r"""(?i)(track[_-]?[12]\b|magnetic[_-]?stripe|magstripe|full[_-]?track)\s*[=:]""", "Storing magnetic-stripe/track data violates PCI DSS", "high", "CWE-312", (".py", ".js", ".ts", ".java", ".go", ".rb", ".php", ".cs", ".sql", ".json")),
    ("RF-FIN-003", r"""(?i)(log(ger|ging)?|print|console\.(log|info|debug|warn)|println|fmt\.print\w*)\b.{0,40}\b(pan|card[_-]?(number|no|num)|ccnum|primary[_-]?account[_-]?number)\b""", "Card number (PAN) written to logs", "high", "CWE-532", (".py", ".js", ".ts", ".java", ".go", ".rb", ".php", ".cs")),
    ("RF-MED-001", r"""(?i)(dicom|pacs|mllp|hl7|fhir)\w*.{0,40}(tls|ssl|secure|https)\s*[=:]\s*(0|false|off|no|none|disabled)""", "Healthcare protocol (DICOM/HL7/FHIR) with transport security disabled", "high", "CWE-319", (".cfg", ".conf", ".ini", ".xml", ".json", ".yaml", ".yml", ".properties", ".py", ".java", ".cs", ".js", ".ts")),
    ("RF-MED-002", r"""(?i)(fhir|dicom|hl7|pacs)\w*.{0,40}(auth\w*|require[_-]?auth|security)\s*[=:]\s*(0|false|off|no|none|disabled|anonymous)""", "Healthcare endpoint (FHIR/DICOM/HL7) allows unauthenticated access", "high", "CWE-306", (".cfg", ".conf", ".ini", ".xml", ".json", ".yaml", ".yml", ".properties", ".py", ".java", ".cs", ".js", ".ts")),
    ("RF-MED-003", r"""(?i)(log(ger|ging)?|print|console\.(log|info|debug)|println)\b.{0,40}\b(ssn|mrn|patient[_-]?(name|id|dob)|date[_-]?of[_-]?birth|diagnosis|icd[_-]?10|phi|medical[_-]?record[_-]?(number|no))\b""", "Protected health information (PHI) written to logs", "high", "CWE-532", (".py", ".js", ".ts", ".java", ".go", ".rb", ".php", ".cs")),

    # --- Expanded coverage: CWEs and language/ecosystem combinations the base rules did not yet reach ---
    ("RF-SAST-100", r"""(?i)\b(set_?cookie|cookie|res\.cookie|addCookie|HttpCookie)\b[^;\n]{0,90}\bsecure\s*[=:]\s*(false|0)\b""", "Cookie set without the Secure flag", "medium", "CWE-614", (".js", ".ts", ".jsx", ".tsx", ".py", ".php", ".java", ".go", ".cs", ".rb")),
    ("RF-SAST-101", r"""(?i)\b(set_?cookie|cookie|res\.cookie|addCookie|HttpCookie)\b[^;\n]{0,90}\bhttp_?only\s*[=:]\s*(false|0)\b""", "Cookie set without the HttpOnly flag", "medium", "CWE-1004", (".js", ".ts", ".jsx", ".tsx", ".py", ".php", ".java", ".go", ".cs", ".rb")),
    ("RF-SAST-102", r"""(?i)\.printStackTrace\s*\(|display_errors["']?\s*,\s*["']?(1|on|true)\b""", "Error detail or stack trace exposed to the user", "medium", "CWE-209", (".java", ".php", ".ini")),
    ("RF-SAST-103", r"""(?i)\$where\s*:|\$function\s*:|\.find\s*\(\s*\{[^}]*\b(req|request)\.(query|params|body|args)\b""", "NoSQL injection (query built from request data)", "high", "CWE-943", (".js", ".ts", ".jsx", ".tsx", ".py")),
    ("RF-SAST-104", r"""(?i)render_template_string\s*\(""", "Server-side template injection (render_template_string)", "high", "CWE-1336", (".py",)),
    ("RF-SAST-105", r"""(?i)Class\.forName\s*\(\s*[^)]*(request\.getParameter|\+)|getattr\s*\(\s*[^)]*\brequest\.|\.constantize\b|\bsend\s*\(\s*params\b""", "Unsafe reflection from user input", "high", "CWE-470", (".java", ".py", ".rb")),
    ("RF-SAST-106", r"""(?i)\bchmod\s*\(\s*[^)]*0o?777\b|FileMode\s*\(\s*0o?777|\.chmod\s*\(\s*0?0?777\b""", "World-writable file permissions (0777)", "medium", "CWE-732", (".py", ".go", ".rb", ".js", ".ts", ".sh", ".bash")),
    ("RF-SAST-107", r"""(?i)\b(axios|fetch|got|http|https)\b[.\w]*\s*\(\s*[^)]*\b(req|request)\.(query|params|body|headers)\b""", "Server-side request forgery: HTTP client called with request-controlled URL", "high", "CWE-918", (".js", ".ts", ".jsx", ".tsx")),
    ("RF-SAST-108", r"""(?i)(new\s+File|os\.Open|os\.ReadFile|ioutil\.ReadFile|fopen|file_get_contents|readfile|new\s+FileStream)\s*\(\s*[^)]*(request\.getParameter|r\.(URL|Form|FormValue|PostForm)|\$_(GET|POST|REQUEST)|Request\[|Request\.Query)""", "Path traversal: file path taken from request data", "high", "CWE-22", (".java", ".go", ".php", ".cs")),
    ("RF-SAST-109", r"""(?i)(MD5|SHA1)\.Create\s*\(|new\s+(MD5|SHA1)CryptoServiceProvider""", "Weak hash algorithm (MD5/SHA-1)", "medium", "CWE-327", (".cs",)),
    ("RF-SAST-110", r"""(?i)(password|passwd|pwd)[^;\n]{0,25}=\s*(hashlib\.(md5|sha1|sha256)|md5|sha1|createHash\s*\(\s*["'](md5|sha1))""", "Password hashed with a fast/weak algorithm (no key-stretching)", "high", "CWE-916", (".py", ".js", ".ts", ".php")),
    # Batch 2: SSRF/open-redirect for more languages, and further uncovered CWEs
    ("RF-SAST-111", r"""(?i)(new\s+URL|openConnection|curl_exec|WebRequest\.Create|HttpWebRequest|http\.Get|http\.NewRequest)\s*\(?\s*[^)]*(request\.getParameter|r\.(URL|Form|FormValue|PostForm)|\$_(GET|POST|REQUEST)|Request\[|Request\.Query)""", "Server-side request forgery: request-controlled URL", "high", "CWE-918", (".java", ".go", ".php", ".cs")),
    ("RF-SAST-112", r"""(?i)(sendRedirect|RedirectToAction|Redirect|header)\s*\(\s*["']?(Location:\s*)?[^)]*(request\.getParameter|\$_(GET|POST|REQUEST)|r\.(URL|Form|FormValue)|Request\[)""", "Open redirect: redirect target from request data", "medium", "CWE-601", (".java", ".php", ".cs", ".go")),
    ("RF-SAST-113", r"""(?i)(log(ger)?\.(info|debug|warn|warning|error|trace)|logging\.(info|debug|warning|error)|console\.log)\s*\(\s*[^)]*\+\s*(request\.|req\.(query|params|body)|\$_(GET|POST|REQUEST)|params\[)""", "Log injection: untrusted input concatenated into a log entry", "medium", "CWE-117", (".py", ".js", ".ts", ".java", ".php", ".go")),
    ("RF-SAST-114", r"""(?i)(xpath|selectNodes|selectSingleNode|\.evaluate|\.compile)\s*\(\s*[^)]*(\+|\$\{|request\.|req\.|\bparams\b|\$_)""", "XPath injection: query built from untrusted input", "high", "CWE-643", (".java", ".cs", ".py", ".js", ".ts")),
    ("RF-SAST-115", r"""(?i)new\s+IvParameterSpec\s*\(\s*["']|AES\.new\([^)]*MODE_(CBC|CFB|OFB)[^)]*,\s*b?["']""", "Hard-coded or static initialisation vector (IV)", "medium", "CWE-329", (".java", ".py")),
    ("RF-SAST-116", r"""(?i)key_size\s*=\s*(512|1024)\b|\.initialize\s*\(\s*(512|1024)\s*\)|new\s+RSACryptoServiceProvider\s*\(\s*(512|1024)\b|GenerateKey\([^)]*,\s*(512|1024)\b""", "Weak asymmetric key size (RSA < 2048-bit)", "medium", "CWE-326", (".py", ".java", ".cs", ".go")),
    ("RF-SAST-117", r"""(?i)HostnameVerifier\s*[^;\n]*->\s*true|ALLOW_ALL_HOSTNAME_VERIFIER|verify\s*\([^)]*\)\s*\{\s*return\s+true\s*;""", "TLS hostname verification disabled (accept-all verifier)", "high", "CWE-297", (".java",)),
    ("RF-SAST-118", r"""(?i)\.permit!|update_attributes?\s*\(\s*params\b|\.new\s*\(\s*params\[""", "Mass assignment from unfiltered params", "medium", "CWE-915", (".rb",)),
    ("RF-SAST-119", r"""(?i)\[\s*["']__proto__["']\s*\]|["']__proto__["']\s*:|Object\.assign\s*\(\s*\{\s*\}\s*,\s*(req|request)\.(body|query|params)""", "Prototype pollution", "high", "CWE-1321", (".js", ".ts", ".jsx", ".tsx")),
    ("RF-SAST-120", r"""(?i)\b(hmac|signature|sig|token|secret|passwd|password|api[_-]?key|digest|mac)\w*\s*==\s*(?!None\b|True\b|False\b|null\b|nil\b|undefined\b|""|'')[A-Za-z_"'$]""", "Timing-unsafe comparison of a secret (use a constant-time compare)", "medium", "CWE-208", (".py", ".js", ".ts", ".java", ".go", ".php", ".rb")),
]
IAC = [   # line patterns for Terraform/Bicep/ARM; Dockerfile, Compose and Kubernetes are parsed in iac_checks
    ("RF-IAC-003", r"(?i)0\.0\.0\.0/0", "Network rule open to the internet (0.0.0.0/0)", "high", (".tf", ".bicep", ".yaml", ".yml", ".json")),
    ("RF-IAC-004", r"(?i)(enable_https_traffic_only|https_only|supportsHttpsTrafficOnly)\s*[=:]\s*false", "Storage/web app allows plain HTTP", "high", (".tf", ".bicep", ".json")),
    ("RF-IAC-005", r"(?i)(public_network_access_enabled|allow_blob_public_access|publicNetworkAccess)\s*[=:]\s*['\"]?(true|Enabled)", "PaaS resource reachable from public network", "high", (".tf", ".bicep", ".json")),
    ("RF-IAC-006", r"(?i)min_tls_version\s*=\s*\"?TLS1_[01]", "Outdated TLS minimum version", "medium", (".tf",)),
    # --- Expanded coverage: cloud misconfiguration (Terraform/CloudFormation/ARM) and Kubernetes workload security ---
    ("RF-IAC-100", r"""(?i)acl\s*=\s*["']public-read(-write)?["']""", "Storage bucket ACL grants public access", "high", (".tf", ".json", ".yaml", ".yml")),
    ("RF-IAC-101", r"""(?i)\b(storage_encrypted|encrypted|encryption_enabled)\s*=\s*false\b""", "Resource encryption at rest disabled", "high", (".tf", ".bicep")),
    ("RF-IAC-102", r"""(?i)\bpublicly_accessible\s*=\s*true\b""", "Database publicly accessible", "high", (".tf",)),
    ("RF-IAC-103", r"""(?i)\bassociate_public_ip_address\s*=\s*true\b""", "Instance assigned a public IP address", "medium", (".tf",)),
    ("RF-IAC-104", r"""(?i)["']?Action["']?\s*[=:]\s*["']\*["']""", "IAM policy grants all actions (*)", "high", (".tf", ".json", ".yaml", ".yml")),
    ("RF-IAC-105", r"""(?i)["']?Principal["']?\s*[=:]\s*["']\*["']""", "IAM policy open to all principals (*)", "high", (".tf", ".json", ".yaml", ".yml")),
    ("RF-IAC-106", r"""(?i)\b(enable_logging|logging_enabled|access_logs_enabled)\s*=\s*false\b""", "Audit/access logging disabled", "medium", (".tf", ".bicep")),
    ("RF-IAC-107", r"""(?i)\bprivileged\s*[=:]\s*true\b""", "Privileged container", "high", (".yaml", ".yml", ".json")),
    ("RF-IAC-108", r"""(?i)\brunAsNonRoot\s*[=:]\s*false\b""", "Container may run as root (runAsNonRoot false)", "medium", (".yaml", ".yml", ".json")),
    ("RF-IAC-109", r"""(?i)\bhostNetwork\s*[=:]\s*true\b""", "Pod uses the host network namespace", "high", (".yaml", ".yml", ".json")),
    ("RF-IAC-110", r"""(?i)\ballowPrivilegeEscalation\s*[=:]\s*true\b""", "Container allows privilege escalation", "high", (".yaml", ".yml", ".json")),
    ("RF-IAC-111", r"""(?i)\bhttp_tokens\s*=\s*["']optional["']""", "EC2 instance metadata v1 (IMDSv1) allowed", "medium", (".tf",)),
    ("RF-IAC-112", r"""(?i)\b(force_destroy|skip_final_snapshot)\s*=\s*true\b""", "Destructive setting (force destroy / no final snapshot)", "low", (".tf",)),
]
AIBOM = [
    ("RF-AI-001", r"(?i)(from_pretrained|hf_hub_download)\(\s*['\"][\w\-]+/[\w\-.]+['\"](?![^)]*revision=)", "AI model pulled without pinned revision", "medium"),
    ("RF-AI-002", r"(?i)trust_remote_code\s*=\s*True", "Model loading executes remote code (trust_remote_code=True)", "high"),  # ratflea:ignore[RF-AI-002] -- detection rule pattern, not model loading
    ("RF-AI-003", r"(?i)torch\.load\((?![^)]*weights_only\s*=\s*True)", "Unsafe pickle-based model deserialisation", "high"),
    ("RF-AI-004", r"(?i)(system_prompt|messages).*\+\s*(request|user_input|req\.)", "Prompt built by concatenating user input (prompt injection)", "medium"),
    ("RF-AI-005", r"(?i)(tools|functions)\s*=\s*\[.*(shell|exec|subprocess|run_command)", "LLM agent exposed to unrestricted shell tool (excessive agency)", "high"),
]
SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "vendor", "bower_components", "third_party",
        "thirdparty", "coverage", ".next", "site-packages"}
MINIFIED = (".min.js", ".bundle.js", ".min.css", "-min.js", ".pack.js")
COMMENT = ("#", "//", "/*", "*", "<!--", "--")


_SAST_RX = [(rid, re.compile(rx), title, sev, cwe, exts) for rid, rx, title, sev, cwe, exts in SAST]
_IAC_RX = [(rid, re.compile(rx), title, sev, exts) for rid, rx, title, sev, exts in IAC]
_AI_RX = [(rid, re.compile(rx), title, sev) for rid, rx, title, sev in AIBOM]
_AI_OWASP = {"RF-AI-004": "LLM01", "RF-AI-005": "LLM06"}
_AI_CWE = {"RF-AI-001": "CWE-1104", "RF-AI-002": "CWE-94", "RF-AI-003": "CWE-502", "RF-AI-004": "CWE-1427", "RF-AI-005": "CWE-250"}


def _iac_applies(fn, exts):
    return fn in exts or fn.endswith(tuple(e for e in exts if e.startswith(".")))


def scan_path(root: str, repo: str = "local") -> list[dict]:
    from . import vendored
    out = []
    third_party = vendored.paths(root)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP and d not in vendored.GENERATED_DIRS]
        for fn in filenames:
            if fn.endswith(MINIFIED):
                continue
            p = os.path.join(dirpath, fn)
            rel = os.path.relpath(p, root)
            # only the rules that apply to this file type; files no rule applies to are not read at all
            sast = [r for r in _SAST_RX if fn.endswith(r[5])]
            iac = [r for r in _IAC_RX if _iac_applies(fn, r[4])]
            if fn.endswith((".yaml", ".yml")) and ".github" in rel:
                iac = []
            ai = _AI_RX if fn.endswith(".py") else []
            if not (sast or iac or ai) or (sast and rel.replace(os.sep, "/") in third_party):
                continue
            try:
                if os.path.getsize(p) > 2_000_000:
                    continue
                lines = open(p, encoding="utf-8", errors="ignore").read().splitlines()
            except OSError:
                continue
            seen = set()
            for i, ln in enumerate(lines, 1):
                if len(ln) > 600:                  # generated or minified code
                    continue
                code = not ln.lstrip().startswith(COMMENT)
                if code:
                    for rid, rx, title, sev, cwe, _ in sast:
                        if (i, cwe) not in seen and rx.search(ln):
                            seen.add((i, cwe))
                            out.append({"engine": "sast", "rule_id": rid, "title": title, "severity": sev, "cwe": cwe,
                                        "file": rel, "line": i, "repo": repo, "evidence": ln.strip()[:160],
                                        "reachable": True, "exposure": "internet",
                                        "autofix": rid in {"RF-SAST-001", "RF-SAST-004", "RF-SAST-006"}})
                for rid, rx, title, sev, _ in iac:
                    if rx.search(ln):
                        out.append({"engine": "iac", "rule_id": rid, "title": title, "severity": sev, "file": rel,
                                    "line": i, "repo": repo, "evidence": ln.strip()[:160], "exposure": "internet"})
                for rid, rx, title, sev in ai:
                    if rx.search(ln):
                        out.append({"engine": "aibom", "rule_id": rid, "title": title, "severity": sev, "file": rel,
                                    "line": i, "repo": repo, "evidence": ln.strip()[:160],
                                    "owasp_llm": _AI_OWASP.get(rid, "LLM03"), "cwe": _AI_CWE.get(rid)})
    return out
