from robot.api.deco import keyword
from robot.api import logger
import requests
import re
import json
import time
import hashlib
from bs4 import BeautifulSoup
from urllib.parse import (
    urlparse,
    urljoin
)
from packaging import version
from urllib3.exceptions import InsecureRequestWarning

requests.packages.urllib3.disable_warnings(
    InsecureRequestWarning
)



@keyword(name='Explorar SQL Injection')
def explorar_sql_injection_login(url_base, endpoint, email_payload, password_payload):

    url = f"{url_base}{endpoint}"

    payload = {
        "email": email_payload,
        "password": password_payload
    }

    headers = {"Content-Type": "application/json"}

    logger.info(f"[SQLi] URL: {url}")
    logger.info(f"[SQLi] Payload: {payload}")

    try:
        response = requests.post(url, json=payload, headers=headers, timeout=10)
    except Exception as e:
        raise AssertionError(f"[SQLi] Erro na requisição: {e}")

    logger.info(f"[SQLi] Status: {response.status_code}")
    logger.info(f"[SQLi] Resposta: {response.text[:300]}")

    if response.status_code == 200 and "token" in response.text.lower():
        raise AssertionError(f"[SQLi] VULNERÁVEL! Login bypass detectado.")

    elif response.status_code == 401:
        logger.info("[SQLi] Seguro")
        return True

    else:
        raise AssertionError(f"[SQLi] Resultado inesperado: {response.status_code}")



@keyword(name='Test Command Injection')
def test_command_injection(url, param_name, payloads, blind_payload=None):

    indicators = ["root", "www-data", "admin", "uid="]

    for payload in payloads:

        params = {param_name: payload}

        logger.info(f"[CMD] Payload: {payload}")

        try:
            response = requests.get(url, params=params, timeout=10)
        except Exception as e:
            raise AssertionError(f"[CMD] Erro: {e}")

        for indicator in indicators:
            if indicator in response.text.lower():
                raise AssertionError(f"[CMD] VULNERÁVEL! Evidência: {indicator}")

    if blind_payload:
        start = time.time()
        try:
            requests.get(url, params={param_name: blind_payload}, timeout=10)
        except Exception as e:
            raise AssertionError(f"[CMD] Erro blind: {e}")

        elapsed = time.time() - start

        if elapsed > 4:
            raise AssertionError(f"[CMD] VULNERÁVEL! Blind Injection ({elapsed:.2f}s)")

    logger.info("[CMD] Seguro")
    return True





@keyword(name='Test LDAP Injection')
def test_ldap_injection(url_base, endpoint, user_payload, password_payload):

    url = f"{url_base}{endpoint}"

    payload = {
        "username": user_payload,
        "password": password_payload
    }

    try:
        response = requests.post(url, json=payload, timeout=10)
    except Exception as e:
        raise AssertionError(f"[LDAP] Erro: {e}")

    if response.status_code == 200 and "token" in response.text.lower():
        raise AssertionError("[LDAP] VULNERÁVEL!")

    elif response.status_code == 401:
        return True

    else:
        raise AssertionError(f"[LDAP] Inesperado: {response.status_code}")





@keyword(name='Test NoSQL Injection')
def test_nosql_injection(url_base, endpoint):

    url = f"{url_base}{endpoint}"

    payload = {
        "email": {"$ne": None},
        "password": {"$ne": None}
    }

    try:
        response = requests.post(url, json=payload, timeout=10)
    except Exception as e:
        raise AssertionError(f"[NoSQL] Erro: {e}")

    if response.status_code == 200:
        raise AssertionError("[NoSQL] VULNERÁVEL!")

    elif response.status_code == 401:
        return True

    else:
        raise AssertionError(f"[NoSQL] Inesperado: {response.status_code}")



@keyword(name='Should Use HTTPS')
def should_use_https(url):

    try:
        response = requests.get(url, allow_redirects=True, timeout=10)
        protocol = urlparse(response.url).scheme
    except Exception as e:
        raise AssertionError(f"[HTTPS] Erro: {e}")

    if protocol != "https":
        raise AssertionError(f"[HTTPS] VULNERÁVEL! Usa {protocol}")

    return True



@keyword(name='Validate Sensitive Data Exposure')
def validate_sensitive_data_exposure(url, method="GET", payload=None):

    try:
        if method.upper() == "POST":
            response = requests.post(url, json=payload, timeout=10)
        else:
            response = requests.get(url, params=payload, timeout=10)
    except Exception as e:
        raise AssertionError(f"[DATA] Erro: {e}")

    content = response.text

    patterns = [
        ("password", r"password\s*[:=]\s*['\"]?([^'\",\s]+)"),
        ("token", r"token\s*[:=]\s*['\"]?([^'\",\s]+)"),
        ("api_key", r"api[_-]?key\s*[:=]\s*['\"]?([^'\",\s]+)"),
        ("secret", r"secret\s*[:=]\s*['\"]?([^'\",\s]+)"),
        ("email", r"([a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,})")
    ]

    for name, pattern in patterns:
        match = re.search(pattern, content, re.IGNORECASE)
        if match:
            exposed_value = match.group(1)
            raise AssertionError(f"[DATA] VULNERÁVEL! {name} exposto: {exposed_value}")

    return True


@keyword(name='Validate Password Is Encrypted')
def validate_password_encrypted(url, payload):

    try:
        response = requests.post(url, json=payload, timeout=10)
    except Exception as e:
        raise AssertionError(f"[PASS] Erro: {e}")

    content = response.text.lower()

    password = payload.get("password")

    if password and password.lower() in content:
        raise AssertionError(f"[PASS] VULNERÁVEL! Senha exposta: {password}")

    return True



@keyword(name='Check Weak Hash Algorithm')
def check_weak_hash_algorithm(url):

    try:
        response = requests.get(url, timeout=10)
    except Exception as e:
        raise AssertionError(f"[HASH] Erro: {e}")

    content = response.text

    patterns = {
        "MD5": r"\b[a-f0-9]{32}\b",
        "SHA1": r"\b[a-f0-9]{40}\b"
    }

    for algo, pattern in patterns.items():
        match = re.search(pattern, content, re.IGNORECASE)
        if match:
            found_hash = match.group(0)
            raise AssertionError(f"[HASH] VULNERÁVEL! {algo} encontrado: {found_hash}")

    return True


@keyword(name='Validate File Integrity')
def validate_file_integrity(file_url, expected_hash, algorithm="sha256"):

    try:
        response = requests.get(file_url, timeout=15)
    except Exception as e:
        raise AssertionError(f"[FILE] Erro ao baixar arquivo: {e}")

    if response.status_code != 200:
        raise AssertionError(f"[FILE] Falha no download: {response.status_code}")

    content = response.content

    try:
        hash_func = hashlib.new(algorithm)
    except Exception:
        raise AssertionError(f"[FILE] Algoritmo inválido: {algorithm}")

    hash_func.update(content)
    calculated_hash = hash_func.hexdigest()

    logger.info(f"[FILE] Hash calculado: {calculated_hash}")
    logger.info(f"[FILE] Hash esperado: {expected_hash}")

    if calculated_hash.lower() != expected_hash.lower():
        raise AssertionError("[FILE] VULNERÁVEL! Integridade comprometida")

    logger.info("[FILE] Integridade OK")
    return True


@keyword(name='Check Unsigned Updates')
def check_unsigned_updates(url, payload, signature_field="signature"):

    
    unsigned_payload = payload.copy()
    unsigned_payload.pop(signature_field, None)

    logger.info(f"[UPDATE] Testando payload sem assinatura: {unsigned_payload}")

    try:
        response = requests.post(url, json=unsigned_payload, timeout=10)
    except Exception as e:
        raise AssertionError(f"[UPDATE] Erro: {e}")

    logger.info(f"[UPDATE] Status: {response.status_code}")
    logger.info(f"[UPDATE] Resposta: {response.text[:300]}")


    if response.status_code in [200, 201]:
        raise AssertionError("[UPDATE] VULNERÁVEL! Update aceito sem assinatura")

    
    elif response.status_code in [400, 401, 403]:
        logger.info("[UPDATE] Seguro (assinatura obrigatória)")
        return True

    else:
        raise AssertionError(f"[UPDATE] Resultado inesperado: {response.status_code}")



@keyword(name='Test CI/CD Pipeline Security')
def test_cicd_pipeline_security(
    base_url,
    endpoints,
    sensitive_keywords=None,
    expected_statuses=None,
    verify_ssl=False,
    headers=None
):

    logger.info("[CI/CD] Iniciando análise de segurança do pipeline")

    if sensitive_keywords is None:
        sensitive_keywords = [
            "token",
            "secret",
            "api_key",
            "password",
            "authorization",
            "bearer",
            "aws_access_key",
            "private_key",
            "jwt",
            "client_secret",
            "ssh-rsa",
            "BEGIN RSA PRIVATE KEY",
            "BEGIN OPENSSH PRIVATE KEY",
            "github_pat",
            "gitlab-ci",
            ".npmrc",
            "_authToken"
        ]

    
    if expected_statuses is None:
        expected_statuses = [
            401,
            403,
            404
        ]

    
    if headers is None:
        headers = {
            "User-Agent": "OWASP-Test-Guild/1.0"
        }

    
    dangerous_endpoints = [
        "/.git/config",
        "/.env",
        "/docker-compose.yml",
        "/Dockerfile",
        "/Jenkinsfile",
        "/.github/workflows",
        "/.gitlab-ci.yml",
        "/azure-pipelines.yml",
        "/package.json",
        "/package-lock.json",
        "/yarn.lock",
        "/composer.json",
        "/requirements.txt",
        "/pom.xml",
        "/npmrc",
        "/.npmrc",
        "/config.js",
        "/swagger",
        "/swagger.json",
        "/openapi.json",
        "/api-docs"
    ]

    
    all_endpoints = list(set(endpoints + dangerous_endpoints))
    findings = []

    
    for endpoint in all_endpoints:
        url = f"{base_url.rstrip('/')}{endpoint}"
        logger.info(f"[CI/CD] Testando endpoint: {url}")

        try:

            response = requests.get(
                url,
                timeout=10,
                verify=verify_ssl,
                headers=headers
            )

        except Exception as e:

            findings.append(
                f"Erro ao acessar {url}: {e}"
            )
            continue

        logger.info(
            f"[CI/CD] Status: {response.status_code}"
        )
        content = response.text.lower()

        
        if response.status_code not in expected_statuses:

            findings.append(
                f"Endpoint potencialmente exposto: "
                f"{url} ({response.status_code})"
            )

        
        for keyword in sensitive_keywords:
            if keyword.lower() in content:
                findings.append(
                    f"Informação sensível encontrada "
                    f"em {url}: {keyword}"
                )

        
        server_headers = [
            "server",
            "x-powered-by",
            "x-aspnet-version"
        ]

        for header in server_headers:
            if header in response.headers:
                findings.append(
                    f"Fingerprint exposto em {url}: "
                    f"{header} = {response.headers[header]}"
                )

        
        security_headers = [
            "Content-Security-Policy",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Strict-Transport-Security"
        ]

        for sec_header in security_headers:
            if sec_header not in response.headers:
                findings.append(
                    f"Header de segurança ausente "
                    f"em {url}: {sec_header}"
                )

        
        ci_indicators = [
            "jenkins",
            "github actions",
            "gitlab runner",
            "teamcity",
            "circleci",
            "azure pipelines"
        ]

        for indicator in ci_indicators:
            if indicator in content:
                findings.append(
                    f"Tecnologia CI/CD identificada "
                    f"em {url}: {indicator}"
                )

        
        exposed_patterns = [
            r'AKIA[0-9A-Z]{16}',  
            r'ghp_[A-Za-z0-9]{36}',  
            r'-----BEGIN PRIVATE KEY-----',
            r'-----BEGIN RSA PRIVATE KEY-----',
            r'eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+'
        ]

        for pattern in exposed_patterns:
            matches = re.findall(
                pattern,
                response.text
            )
            if matches:
                findings.append(
                    f"Possível segredo/token exposto "
                    f"em {url}: {matches[0][:30]}"
                )

    
    if findings:
        logger.warn("[CI/CD] RISCOS IDENTIFICADOS:")
        for finding in findings:
            logger.warn(f"[CI/CD] {finding}")
        raise AssertionError(
            f"[CI/CD] "
            f"{len(findings)} riscos encontrados"
        )
    
    logger.info(
        "[CI/CD] Nenhuma exposição crítica detectada"
    )
    return True






@keyword(name='Test Rate Limiting')
def test_rate_limiting(url, method="GET", payload=None, headers=None, requests_count=20, delay=0):

    logger.info(f"[RATE] Iniciando teste em: {url}")
    logger.info(f"[RATE] Total de requisições: {requests_count}")

    blocked = False
    status_codes = []

    for i in range(requests_count):

        try:
            if method.upper() == "POST":
                response = requests.post(url, json=payload, headers=headers, timeout=10)
            else:
                response = requests.get(url, params=payload, headers=headers, timeout=10)

        except Exception as e:
            raise AssertionError(f"[RATE] Erro na requisição {i}: {e}")

        status_codes.append(response.status_code)

        logger.info(f"[RATE] Req {i+1}: {response.status_code}")

       
        if response.status_code in [429, 403]:
            logger.info(f"[RATE] Bloqueio detectado na requisição {i+1}")
            blocked = True
            break

        if delay > 0:
            time.sleep(delay)

    
    if not blocked:
        raise AssertionError("[RATE] VULNERÁVEL! Nenhum rate limiting detectado")

    logger.info("[RATE] Proteção de rate limiting ativa")
    return True


@keyword(name='Validate Business Logic Flaw')
def validate_business_logic_flaw(url, method="GET", payload=None, expected_status=None, forbidden_text=None):
    logger.info(f"[LOGIC] URL: {url}")
    logger.info(f"[LOGIC] Método: {method}")
    logger.info(f"[LOGIC] Payload: {payload}")

    try:
        if method.upper() == "POST":
            response = requests.post(url, json=payload, timeout=10)
        else:
            response = requests.get(url, params=payload, timeout=10)
    except Exception as e:
        raise AssertionError(f"[LOGIC] Erro: {e}")

    logger.info(f"[LOGIC] Status: {response.status_code}")
    logger.info(f"[LOGIC] Resposta: {response.text[:300]}")

    content = response.text.lower()

    
    if expected_status and response.status_code != expected_status:
        raise AssertionError(
            f"[LOGIC] VULNERÁVEL! Esperado status {expected_status}, mas recebeu {response.status_code}"
        )

    if forbidden_text and forbidden_text.lower() in content:
        raise AssertionError(
            f"[LOGIC] VULNERÁVEL! Conteúdo proibido detectado: {forbidden_text}"
        )

    logger.info("[LOGIC] Seguro")
    return True
# mais generico


@keyword(name='Test Brute Force Protection')
def test_brute_force_protection(url, endpoint, email, wrong_password, attempts=5):

    full_url = f"{url}{endpoint}"

    logger.info(f"[BRUTE] Testando brute force em: {full_url}")
    logger.info(f"[BRUTE] Usuário: {email}")
    logger.info(f"[BRUTE] Tentativas: {attempts}")

    blocked = False

    for i in range(attempts):
        payload = {
            "email": email,
            "password": wrong_password
        }

        try:
            response = requests.post(full_url, json=payload, timeout=10)
        except Exception as e:
            raise AssertionError(f"[BRUTE] Erro: {e}")

        logger.info(f"[BRUTE] Tentativa {i+1} → Status: {response.status_code}")

        if response.status_code in [429, 403]:
            logger.info("[BRUTE] Proteção detectada (bloqueio ativo)")
            blocked = True
            break

    if not blocked:
        raise AssertionError("[BRUTE] VULNERÁVEL! Sem proteção contra brute force")

    return True

@keyword(name='Validate Workflow Enforcement')
def validate_workflow_enforcement(url, method="GET", payload=None, expected_status=None):
    logger.info(f"[FLOW] URL: {url}")
    logger.info(f"[FLOW] Método: {method}")
    logger.info(f"[FLOW] Payload: {payload}")

    try:
        if method.upper() == "POST":
            response = requests.post(url, json=payload, timeout=10)
        else:
            response = requests.get(url, params=payload, timeout=10)
    except Exception as e:
        raise AssertionError(f"[FLOW] Erro: {e}")

    logger.info(f"[FLOW] Status: {response.status_code}")
    logger.info(f"[FLOW] Resposta: {response.text[:300]}")

    if expected_status and response.status_code != expected_status:
        raise AssertionError(
            f"[FLOW] VULNERÁVEL! Workflow bypass detectado (esperado {expected_status}, recebeu {response.status_code})"
        )

    logger.info("[FLOW] Workflow corretamente aplicado")
    return True

 
@keyword(name='Check Dependency Vulnerabilities')
def check_dependency_vulnerabilities(url):

    logger.info(f"[DEPS] Iniciando análise de dependências em: {url}")

    findings = []

    headers_to_check = [
        "Server",
        "X-Powered-By",
        "X-AspNet-Version",
        "X-Generator"
    ]

    tech_patterns = {
        "AngularJS": r"angular(\.min)?\.js",
        "React": r"react(\.min)?\.js",
        "Vue.js": r"vue(\.min)?\.js",
        "jQuery": r"jquery[-\.]([0-9\.]+)?",
        "Bootstrap": r"bootstrap(\.min)?\.(css|js)",
        "Express": r"express",
        "Laravel": r"laravel",
        "Django": r"django",
        "Flask": r"flask",
        "Next.js": r"_next",
        "Nuxt.js": r"_nuxt",
        "WordPress": r"wp-content",
        "Drupal": r"drupal",
        "ASP.NET": r"asp.net",
    }

    sensitive_files = [
        "/package.json",
        "/package-lock.json",
        "/yarn.lock",
        "/composer.json",
        "/requirements.txt",
        "/pom.xml",
        "/Gemfile",
        "/webpack.config.js",
        "/.env",
        "/config.js"
    ]

    vulnerable_versions = {
        "jquery": ["1.", "2."],
        "angular": ["1."],
        "bootstrap": ["3."]
    }

    try:
        response = requests.get(url, timeout=10, verify=False)

    except Exception as e:
        raise AssertionError(f"[DEPS] Erro ao acessar alvo: {e}")

    html = response.text.lower()
    headers = response.headers

    for header in headers_to_check:
        if header in headers:
            findings.append(f"Header exposto: {header} = {headers[header]}")
    
    soup = BeautifulSoup(html, "html.parser")

    scripts = soup.find_all("script", src=True)
    styles = soup.find_all("link", href=True)

    assets = []

    for script in scripts:
        assets.append(script["src"])

    for style in styles:
        assets.append(style["href"])

    
    for asset in assets:
        asset_lower = asset.lower()

        for tech, pattern in tech_patterns.items():

            if re.search(pattern, asset_lower):
                findings.append(f"Tecnologia detectada: {tech}")

                for vuln_tech, versions in vulnerable_versions.items():
                    if vuln_tech in asset_lower:

                        for version in versions:
                            if version in asset_lower:
                                findings.append(
                                    f"VERSÃO POSSIVELMENTE VULNERÁVEL: {asset}"
                                )
    for file in sensitive_files:
        try:
            file_url = url.rstrip("/") + file
            r = requests.get(file_url, timeout=5)
            if r.status_code == 200:
                findings.append(
                    f"Arquivo sensível acessível: {file}"
                )
        except:
            pass
    security_headers = [
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Strict-Transport-Security"
    ]
    for header in security_headers:

        if header not in headers:
            findings.append(
                f"Header de segurança ausente: {header}"
            )
    if findings:
        logger.warn("[DEPS] POSSÍVEIS RISCOS ENCONTRADOS:")

        for item in findings:
            logger.warn(f" - {item}")

        raise AssertionError(
            f"[DEPS] Foram encontrados {len(findings)} possíveis riscos"
        )
    logger.info("[DEPS] Nenhuma vulnerabilidade detectada")
    return True


@keyword(name='Validate Component Version')
def validate_component_version(url):

    logger.info(f"[VERSION] Iniciando análise de componentes: {url}")

    findings = []
    vulnerable_findings = []

    
    tech_patterns = {
        "jQuery": r"jquery[-\.]?(\d+\.\d+\.\d+)",
        "AngularJS": r"angular(?:\.min)?\.js",
        "Bootstrap": r"bootstrap[-\.]?(\d+\.\d+\.\d+)",
        "React": r"react(?:\.production)?(?:\.min)?\.js",
        "Vue": r"vue(?:\.min)?\.js",
        "Ember": r"ember(?:\.min)?\.js",
        "Lodash": r"lodash(?:\.min)?\.js",
        "MomentJS": r"moment(?:\.min)?\.js",
        "Next.js": r"_next",
        "Nuxt.js": r"_nuxt",
        "TailwindCSS": r"tailwind",
    }

    
    vulnerable_versions = {
        "jquery": ["1.", "2."],
        "angular": ["1."],
        "bootstrap": ["3."],
        "lodash": ["4.17.15", "4.17.19"],
        "moment": ["2.19.", "2.20."]
    }

    try:

        response = requests.get(
            url,
            timeout=10,
            verify=False,
            headers={
                "User-Agent": "Mozilla/5.0"
            }
        )

    except Exception as e:
        raise AssertionError(f"[VERSION] Erro na requisição: {e}")

    headers = response.headers
    html = response.text.lower()

    
    fingerprint_headers = [
        "Server",
        "X-Powered-By",
        "X-AspNet-Version",
        "Via"
    ]

    for header in fingerprint_headers:

        if header in headers:

            findings.append(
                f"{header}: {headers[header]}"
            )

    
    soup = BeautifulSoup(html, "html.parser")

    js_files = []

    for script in soup.find_all("script", src=True):

        src = script["src"]

        full_url = urljoin(url, src)

        js_files.append(full_url)

    
    for js in js_files:

        logger.info(f"[VERSION] Analisando JS: {js}")

        try:

            js_response = requests.get(
                js,
                timeout=5,
                verify=False
            )

            js_content = js_response.text.lower()

        except:
            continue

        
        for tech, pattern in tech_patterns.items():
            matches = re.findall(pattern, js)
            if matches:

                findings.append(
                    f"{tech} detectado em {js}"
                )

                
                for version in matches:

                    findings.append(
                        f"{tech} versão detectada: {version}"
                    )

                    
                    for weak in vulnerable_versions:
                        if weak.lower() in tech.lower():
                            weak_versions = vulnerable_versions[weak]
                            for weak_version in weak_versions:
                                if version.startswith(weak_version):
                                    vulnerable_findings.append(
                                        f"{tech} versão vulnerável: {version}"
                                    )

        
        inline_versions = re.findall(
            r"(?:version|v=|ver=)[\"'=:\s]?(\d+\.\d+\.\d+)",
            js_content
        )

        for version in inline_versions:

            findings.append(
                f"Versão encontrada no JS: {version}"
            )

    
    manifest_files = [
        "/package.json",
        "/package-lock.json",
        "/yarn.lock",
        "/composer.json",
        "/requirements.txt",
        "/pom.xml"
    ]

    for manifest in manifest_files:
        manifest_url = url.rstrip("/") + manifest

        try:

            r = requests.get(
                manifest_url,
                timeout=5,
                verify=False
            )

            if r.status_code == 200:

                findings.append(
                    f"Manifest exposto: {manifest}"
                )

        except:
            pass

    
    cdn_patterns = [
        "cdnjs.cloudflare.com",
        "unpkg.com",
        "jsdelivr.net",
        "googleapis.com"
    ]

    for js in js_files:
        for cdn in cdn_patterns:
            if cdn in js:
                findings.append(
                    f"Dependência CDN detectada: {js}"
                )

    
    if vulnerable_findings:
        logger.warn("[VERSION] COMPONENTES VULNERÁVEIS:")
        for vuln in vulnerable_findings:
            logger.warn(vuln)
        raise AssertionError(
            f"[VERSION] {len(vulnerable_findings)} componentes vulneráveis detectados"
        )

    
    if findings:
        logger.info("[VERSION] COMPONENTES DETECTADOS:")
        for item in findings:
            logger.info(item)
        return True

    logger.info("[VERSION] Nenhum componente identificado")
    return True


@keyword(name='Scan Known CVEs')
def scan_known_cves(url):

    logger.info(f"[CVE] Iniciando análise dinâmica de CVEs em: {url}")

    detected_components = []
    vulnerabilities = []

    tech_patterns = {

        "jquery": r"jquery[-\.]?(\d+\.\d+\.\d+)",
        "bootstrap": r"bootstrap[-\.]?(\d+\.\d+\.\d+)",
        "lodash": r"lodash[-\.]?(\d+\.\d+\.\d+)",
        "moment": r"moment[-\.]?(\d+\.\d+\.\d+)",
        "vue": r"vue[-\.]?(\d+\.\d+\.\d+)",
        "react": r"react[-\.]?(\d+\.\d+\.\d+)",
        "axios": r"axios[-\.]?(\d+\.\d+\.\d+)",
        "handlebars": r"handlebars[-\.]?(\d+\.\d+\.\d+)",
        "underscore": r"underscore[-\.]?(\d+\.\d+\.\d+)",
        "jquery-ui": r"jquery-ui[-\.]?(\d+\.\d+\.\d+)",
        "socket.io": r"socket\.io[-\.]?(\d+\.\d+\.\d+)"
    }

    try:

        response = requests.get(
            url,
            timeout=10,
            verify=False,
            headers={
                "User-Agent": "OWASP-Test-Guild/1.0"
            }
        )

    except Exception as e:

        raise AssertionError(
            f"[CVE] Erro ao acessar alvo: {e}"
        )

    html = response.text.lower()

    soup = BeautifulSoup(
        html,
        "html.parser"
    )

    js_assets = []

    for script in soup.find_all(
        "script",
        src=True
    ):

        src = script["src"]

        full_url = urljoin(
            url,
            src
        )

        js_assets.append(full_url)

    detected_cache = set()

    for js_url in js_assets:

        logger.info(
            f"[CVE] Analisando asset JS: {js_url}"
        )

        try:

            js_response = requests.get(
                js_url,
                timeout=5,
                verify=False
            )

            js_content = js_response.text.lower()

        except:
            continue

        for tech, pattern in tech_patterns.items():

            matches = re.findall(
                pattern,
                js_url.lower()
            )

            if not matches:

                matches = re.findall(
                    pattern,
                    js_content
                )

            if matches:

                detected_version = matches[0]

                cache_key = (
                    f"{tech}:{detected_version}"
                )

                if cache_key in detected_cache:
                    continue

                detected_cache.add(cache_key)

                component = {
                    "technology": tech,
                    "version": detected_version,
                    "source": js_url

                }
                detected_components.append(component)

    manifests = [

        "/package.json",
        "/package-lock.json",
        "/yarn.lock",
        "/composer.json",
        "/requirements.txt",
        "/pom.xml",
        "/webpack.config.js",
        "/vite.config.js"

    ]

    for manifest in manifests:

        manifest_url = (
            url.rstrip("/") + manifest
        )

        try:

            r = requests.get(
                manifest_url,
                timeout=5,
                verify=False
            )

            if r.status_code == 200:

                logger.warn(
                    f"[CVE] Manifest exposto: "
                    f"{manifest}"
                )

        except:
            pass

    for component in detected_components:

        tech = component["technology"]

        detected_version = component["version"]

        logger.info(
            f"[CVE] Consultando CVEs para "
            f"{tech} {detected_version}"
        )

        try:

            osv_url = (
                "https://api.osv.dev/v1/query"
            )

            payload = {
                "package": {
                    "name": tech,
                    "ecosystem": "npm"

                },
                "version": detected_version

            }

            api_response = requests.post(
                osv_url,
                json=payload,
                timeout=15
            )

            if api_response.status_code != 200:

                logger.warn(
                    f"[CVE] API retornou "
                    f"{api_response.status_code}"
                )

                continue

            data = api_response.json()

        except Exception as e:

            logger.warn(
                f"[CVE] Erro ao consultar "
                f"API OSV: {e}"
            )

            continue

        vulns = data.get(
            "vulns",
            []
        )

        if not vulns:
            continue

        for vuln in vulns:
            vuln_id = vuln.get(
                "id",
                "UNKNOWN"
            )

            summary = vuln.get(
                "summary",
                "Sem resumo"
            )

            details = vuln.get(
                "details",
                "Sem descrição detalhada"
            )

            aliases = vuln.get(
                "aliases",
                []
            )

            published = vuln.get(
                "published",
                "UNKNOWN"
            )

            modified = vuln.get(
                "modified",
                "UNKNOWN"
            )

            severity = "UNKNOWN"

            severity_data = vuln.get(
                "severity",
                []
            )

            if severity_data:

                severity = severity_data[0].get(
                    "score",
                    "UNKNOWN"
                )

            references = []

            refs = vuln.get(
                "references",
                []
            )
            for ref in refs:

                ref_type = ref.get(
                    "type",
                    "UNKNOWN"
                )

                ref_url = ref.get(
                    "url",
                    ""
                )

                references.append({
                    "type": ref_type,
                    "url": ref_url

                })

            affected_versions = []
            affected = vuln.get(
                "affected",
                []
            )

            for item in affected:
                ranges = item.get(
                    "ranges",
                    []
                )

                for r in ranges:
                    events = r.get(
                        "events",
                        []
                    )

                    for event in events:
                        affected_versions.append(
                            event
                        )

            cwe_patterns = re.findall(
                r"CWE-\d+",
                details,
                re.IGNORECASE
            )

            exploitability = "UNKNOWN"
            details_lower = details.lower()

            if (
                "remote code execution"
                in details_lower
            ):
                exploitability = "CRITICAL"

            elif "xss" in details_lower:
                exploitability = "HIGH"

            elif "csrf" in details_lower:
                exploitability = "MEDIUM"

            elif "dos" in details_lower:
                exploitability = "MEDIUM"

            remediation = (
                "Atualizar componente "
                "para versão segura "
                "recomendada pelo fornecedor"
            )

            vulnerabilities.append({
                "technology": tech,

                "version": detected_version,

                "cve": vuln_id,

                "summary": summary,

                "details": details,

                "severity": severity,

                "aliases": aliases,

                "published": published,

                "modified": modified,

                "references": references,

                "affected_versions": affected_versions,

                "cwe": cwe_patterns,

                "exploitability": exploitability,

                "remediation": remediation,

                "source": component["source"]
            })

    if detected_components:

        logger.info(
            "[CVE] COMPONENTES DETECTADOS:"
        )

        for comp in detected_components:
            logger.info(
                f"{comp['technology']} "
                f"{comp['version']} "
                f"({comp['source']})"
            )

    if vulnerabilities:
        logger.warn(
            "[CVE] VULNERABILIDADES ENCONTRADAS:"
        )

        for vuln in vulnerabilities:
            logger.warn(
                f"""
================ CVE DETECTADA ================

Tecnologia       : {vuln['technology']}
Versão           : {vuln['version']}

CVE              : {vuln['cve']}
Aliases          : {vuln['aliases']}

Severity         : {vuln['severity']}
Exploitabilidade : {vuln['exploitability']}

Publicada em     : {vuln['published']}
Atualizada em    : {vuln['modified']}

Resumo:
{vuln['summary']}
Descrição:
{vuln['details'][:1500]}
CWEs:
{vuln['cwe']}
Versões Afetadas:
{vuln['affected_versions']}
Correção:
{vuln['remediation']}
Origem:
{vuln['source']}
Referências:
{vuln['references']}
================================================
"""
            )
        raise AssertionError(
            f"[CVE] "
            f"{len(vulnerabilities)} "
            f"vulnerabilidades encontradas"
        )

    logger.info(
        "[CVE] Nenhuma CVE detectada"
    )

    return True

@keyword(name='Test SSRF External Callback')
def test_ssrf_external_callback(url, param_name, callback_url):

    params = {param_name: callback_url}

    logger.info(f"[SSRF-EXT] Testando callback para: {callback_url}")

    try:
        response = requests.get(url, params=params, timeout=10)
    except Exception as e:
        raise AssertionError(f"[SSRF-EXT] Erro: {e}")

    if response.status_code in [200, 302]:
        logger.warn("[SSRF-EXT] POSSÍVEL SSRF! Verifique logs do callback")

    else:
        logger.info("[SSRF-EXT] Sem evidência direta (verificar manualmente)")

    return True

@keyword(name='Validate URL Input Sanitization')
def validate_url_input_sanitization(url, param_name):

    payloads = [
        "file:///etc/passwd",
        "gopher://127.0.0.1",
        "ftp://malicious.com",
        "http://127.0.0.1",
        "http://localhost/admin"
    ]

    for payload in payloads:

        params = {param_name: payload}
        logger.info(f"[SANITIZE] Payload: {payload}")

        try:
            response = requests.get(url, params=params, timeout=10)
        except Exception as e:
            raise AssertionError(f"[SANITIZE] Erro: {e}")

        if response.status_code == 200:
            raise AssertionError(f"[SANITIZE] VULNERÁVEL! URL maliciosa aceita: {payload}")

    logger.info("[SANITIZE] Sanitização OK")
    return True

@keyword(name='Validate Security Logging')
def validate_security_logging(
    action_url,
    log_url,
    payload=None,
    method="POST",
    wait_time=3,
    required_keywords=None,
    forbidden_keywords=None,
    expected_status_codes=None
):

    logger.info("[LOG] Iniciando validação de logging de segurança")

    if required_keywords is None:
        required_keywords = [
            "login",
            "failed",
            "unauthorized",
            "error",
            "invalid",
            "forbidden",
            "blocked",
            "authentication"
        ]

    if forbidden_keywords is None:
        forbidden_keywords = [
            "password",
            "token",
            "secret",
            "api_key"
        ]

    if expected_status_codes is None:
        expected_status_codes = [200, 201, 401, 403]

    logger.info(f"[LOG] Executando ação em: {action_url}")

    try:

        if method.upper() == "POST":
            action_response = requests.post(
                action_url,
                json=payload,
                timeout=10,
                verify=False
            )

        else:
            action_response = requests.get(
                action_url,
                params=payload,
                timeout=10,
                verify=False
            )

    except Exception as e:
        raise AssertionError(
            f"[LOG] Erro ao executar ação: {e}"
        )

    logger.info(
        f"[LOG] Status da ação: {action_response.status_code}"
    )

    if action_response.status_code not in expected_status_codes:
        raise AssertionError(
            f"[LOG] Resposta inesperada da aplicação: "
            f"{action_response.status_code}"
        )

    
    logger.info(
        f"[LOG] Aguardando {wait_time}s para geração dos logs"
    )

    time.sleep(wait_time)
    logger.info(f"[LOG] Consultando logs em: {log_url}")

    try:
        log_response = requests.get(
            log_url,
            timeout=10,
            verify=False
        )

    except Exception as e:
        raise AssertionError(
            f"[LOG] Erro ao consultar logs: {e}"
        )

    logger.info(
        f"[LOG] Status do endpoint de logs: "
        f"{log_response.status_code}"
    )

    if log_response.status_code != 200:
        raise AssertionError(
            "[LOG] Endpoint de logs inacessível"
        )

    content = log_response.text.lower()

    
    found_keywords = []

    for keyword in required_keywords:
        if keyword.lower() in content:
            found_keywords.append(keyword)

    
    if not found_keywords:
        raise AssertionError(
            "[LOG] VULNERÁVEL! "
            "Nenhum evento de segurança foi registrado"
        )
    sensitive_exposed = []

    for keyword in forbidden_keywords:
        if keyword.lower() in content:
            sensitive_exposed.append(keyword)

    
    if sensitive_exposed:
        raise AssertionError(
            f"[LOG] VULNERÁVEL! "
            f"Dados sensíveis expostos em logs: "
            f"{sensitive_exposed}"
        )

    
    log_patterns = [
        r'ip',
        r'user',
        r'email',
        r'failed',
        r'unauthorized',
        r'403',
        r'401'
    ]
    evidence_found = []

    for pattern in log_patterns:
        if re.search(pattern, content, re.IGNORECASE):
            evidence_found.append(pattern)
    logger.info("[LOG] Evidências encontradas nos logs:")

    for evidence in evidence_found:
        logger.info(f"[LOG] - {evidence}")
    logger.info(
        "[LOG] Logging de segurança validado com sucesso"
    )
    return True

@keyword(name='Check Log for Failed Logins')
def check_log_for_failed_logins(login_url, log_url, email, wrong_password):

    payload = {
        "email": email,
        "password": wrong_password
    }

    logger.info("[LOG-LOGIN] Gerando tentativa de login inválida")

    try:
        requests.post(login_url, json=payload, timeout=10)
    except Exception as e:
        raise AssertionError(f"[LOG-LOGIN] Erro no login: {e}")

    time.sleep(2)

    try:
        response = requests.get(log_url, timeout=10)
    except Exception as e:
        raise AssertionError(f"[LOG-LOGIN] Erro ao consultar logs: {e}")

    content = response.text.lower()

    if "failed" not in content and "invalid" not in content:
        raise AssertionError("[LOG-LOGIN] VULNERÁVEL! Falha de login não registrada")

    logger.info("[LOG-LOGIN] Falhas de login estão sendo logadas")
    return True

@keyword(name='Validate Alerting Mechanism')
def validate_alerting_mechanism(login_url, alert_url, email, wrong_password, attempts=5):

    logger.info("[ALERT] Simulando múltiplas falhas de login")

    for i in range(attempts):
        payload = {
            "email": email,
            "password": wrong_password
        }

        try:
            requests.post(login_url, json=payload, timeout=10)
        except Exception as e:
            raise AssertionError(f"[ALERT] Erro: {e}")

    time.sleep(3)

    try:
        response = requests.get(alert_url, timeout=10)
    except Exception as e:
        raise AssertionError(f"[ALERT] Erro ao verificar alertas: {e}")

    content = response.text.lower()

    indicators = ["alert", "blocked", "suspicious", "warning"]

    if not any(i in content for i in indicators):
        raise AssertionError("[ALERT] VULNERÁVEL! Nenhum alerta gerado")

    logger.info("[ALERT] Sistema de alerta ativo")
    return True

@keyword(name='Should Not Access Resource Without Authentication')
def should_not_access_without_auth(url, method="GET"):

    logger.info(f"[AUTH] Testando acesso sem autenticação: {url}")

    try:
        if method.upper() == "POST":
            response = requests.post(url, timeout=10)
        else:
            response = requests.get(url, timeout=10)
    except Exception as e:
        raise AssertionError(f"[AUTH] Erro: {e}")

    logger.info(f"[AUTH] Status: {response.status_code}")

    if response.status_code == 200:
        raise AssertionError("[AUTH] VULNERÁVEL! Acesso permitido sem autenticação")

    logger.info("[AUTH] Seguro (bloqueado corretamente)")
    return True

@keyword(name='Should Not Access Resource With Different User Role')
def should_not_access_with_wrong_role(url, headers):

    logger.info(f"[ROLE] Testando acesso com role incorreta: {url}")
    logger.info(f"[ROLE] Headers: {headers}")

    try:
        response = requests.get(url, headers=headers, timeout=10)
    except Exception as e:
        raise AssertionError(f"[ROLE] Erro: {e}")

    logger.info(f"[ROLE] Status: {response.status_code}")

    if response.status_code == 200:
        raise AssertionError("[ROLE] VULNERÁVEL! Usuário com role incorreta teve acesso")

    logger.info("[ROLE] Seguro (acesso negado)")
    return True

@keyword(name='Validate Horizontal Privilege Escalation')
def validate_horizontal_privilege_escalation(url, headers, forbidden_user_id):

    logger.info(f"[HORIZONTAL] URL: {url}")
    logger.info(f"[HORIZONTAL] Tentando acessar ID de outro usuário: {forbidden_user_id}")

    try:
        response = requests.get(url, headers=headers, timeout=10)
    except Exception as e:
        raise AssertionError(f"[HORIZONTAL] Erro: {e}")

    content = response.text.lower()

    logger.info(f"[HORIZONTAL] Status: {response.status_code}")

    if str(forbidden_user_id) in content:
        raise AssertionError("[HORIZONTAL] VULNERÁVEL! Acesso a dados de outro usuário")

    logger.info("[HORIZONTAL] Seguro")
    return True

@keyword(name='Validate Vertical Privilege Escalation')
def validate_vertical_privilege_escalation(url, headers):

    logger.info(f"[VERTICAL] Testando acesso a recurso administrativo: {url}")

    try:
        response = requests.get(url, headers=headers, timeout=10)
    except Exception as e:
        raise AssertionError(f"[VERTICAL] Erro: {e}")

    logger.info(f"[VERTICAL] Status: {response.status_code}")

    if response.status_code == 200:
        raise AssertionError("[VERTICAL] VULNERÁVEL! Usuário comum acessou recurso de admin")

    logger.info("[VERTICAL] Seguro")
    return True

@keyword(name='Check Default Credentials')
def check_default_credentials(url, endpoint, credentials_list):

    full_url = f"{url}{endpoint}"

    logger.info(f"[DEFAULT] Testando credenciais padrão em: {full_url}")

    for cred in credentials_list:
        payload = {
            "email": cred["user"],
            "password": cred["pass"]
        }

        logger.info(f"[DEFAULT] Testando: {cred}")

        try:
            response = requests.post(full_url, json=payload, timeout=10)
        except Exception as e:
            raise AssertionError(f"[DEFAULT] Erro: {e}")

        if response.status_code == 200 and "token" in response.text.lower():
            raise AssertionError(f"[DEFAULT] VULNERÁVEL! Credencial padrão válida: {cred}")

    logger.info("[DEFAULT] Seguro (nenhuma credencial padrão funcionou)")
    return True

@keyword(name='Validate Security Headers')
def validate_security_headers(url):

    logger.info(f"[HEADERS] Verificando headers em: {url}")

    try:
        response = requests.get(url, timeout=10)
    except Exception as e:
        raise AssertionError(f"[HEADERS] Erro: {e}")

    headers = response.headers

    required_headers = [
        "Content-Security-Policy",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Strict-Transport-Security"
    ]

    missing = []

    for header in required_headers:
        if header not in headers:
            missing.append(header)

    if missing:
        raise AssertionError(f"[HEADERS] VULNERÁVEL! Headers ausentes: {missing}")

    logger.info("[HEADERS] Todos os headers de segurança estão presentes")
    return True

import socket

@keyword(name='Check Open Ports')
def check_open_ports(host, ports=None):

    if ports is None:
        ports = [21, 22, 23, 25, 80, 443, 3306, 8080]

    logger.info(f"[PORT] Escaneando host: {host}")
    open_ports = []

    for port in ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)

        result = sock.connect_ex((host, port))

        if result == 0:
            open_ports.append(port)

        sock.close()

    if open_ports:
        raise AssertionError(f"[PORT] VULNERÁVEL! Portas abertas: {open_ports}")

    logger.info("[PORT] Nenhuma porta crítica aberta")
    return True
# utilizar api de escaneamento de portas para evitar bloqueios e ser mais eficiente

@keyword(name='Validate Debug Mode Disabled')
def validate_debug_mode_disabled(url):

    logger.info(f"[DEBUG] Verificando modo debug em: {url}")

    try:
        response = requests.get(url, timeout=10)
    except Exception as e:
        raise AssertionError(f"[DEBUG] Erro: {e}")

    content = response.text.lower()

    debug_indicators = [
        "stack trace",
        "exception",
        "debug",
        "traceback",
        "error on line",
        "undefined variable"
    ]

    for indicator in debug_indicators:
        if indicator in content:
            raise AssertionError(f"[DEBUG] VULNERÁVEL! Debug exposto: {indicator}")

    logger.info("[DEBUG] Seguro (sem debug exposto)")
    return True

@keyword(name='Test Weak Password Policy')
def test_weak_password_policy(url, endpoint, email, weak_password):

    full_url = f"{url}{endpoint}"

    payload = {
        "email": email,
        "password": weak_password
    }

    logger.info(f"[WEAK PASS] Testando senha fraca: {weak_password}")

    try:
        response = requests.post(full_url, json=payload, timeout=10)
    except Exception as e:
        raise AssertionError(f"[WEAK PASS] Erro: {e}")

    logger.info(f"[WEAK PASS] Status: {response.status_code}")

    # 🚨 Se aceitou cadastro/login com senha fraca
    if response.status_code in [200, 201]:
        raise AssertionError("[WEAK PASS] VULNERÁVEL! Senha fraca aceita")

    logger.info("[WEAK PASS] Seguro (senha fraca rejeitada)")
    return True
# api para determinar se a senha é fraca

@keyword(name='Test Account Lockout')
def test_account_lockout(url, endpoint, email, wrong_password, attempts=5):

    full_url = f"{url}{endpoint}"

    logger.info(f"[LOCKOUT] Testando lockout em: {full_url}")

    locked = False

    for i in range(attempts):

        payload = {
            "email": email,
            "password": wrong_password
        }

        try:
            response = requests.post(full_url, json=payload, timeout=10)
        except Exception as e:
            raise AssertionError(f"[LOCKOUT] Erro: {e}")

        logger.info(f"[LOCKOUT] Tentativa {i+1}: {response.status_code}")

        if response.status_code in [429, 403]:
            logger.info("[LOCKOUT] Conta bloqueada")
            locked = True
            break

    if not locked:
        raise AssertionError("[LOCKOUT] VULNERÁVEL! Sem bloqueio de conta")

    return True

@keyword(name='Validate Session Management')
def validate_session_management(login_url, protected_url, payload):

    logger.info("[SESSION] Iniciando teste de sessão")

    try:
        login_response = requests.post(login_url, json=payload, timeout=10)
    except Exception as e:
        raise AssertionError(f"[SESSION] Erro login: {e}")

    if login_response.status_code != 200:
        raise AssertionError("[SESSION] Falha no login")

    token = None


    try:
        token = login_response.json().get("token")
    except:
        pass

    if not token:
        raise AssertionError("[SESSION] Token não encontrado")

    headers = {"Authorization": f"Bearer {token}"}

   
    response_valid = requests.get(protected_url, headers=headers, timeout=10)

    if response_valid.status_code != 200:
        raise AssertionError("[SESSION] Token válido não funcionou")

    
    headers_invalid = {"Authorization": "Bearer invalidtoken"}

    response_invalid = requests.get(protected_url, headers=headers_invalid, timeout=10)

    if response_invalid.status_code == 200:
        raise AssertionError("[SESSION] VULNERÁVEL! Token inválido ainda funciona")

    logger.info("[SESSION] Gerenciamento de sessão OK")
    return True

@keyword(name='Test Credential Stuffing')
def test_credential_stuffing(url, endpoint, credential_list):

    full_url = f"{url}{endpoint}"

    logger.info(f"[STUFFING] Testando credential stuffing em: {full_url}")

    for cred in credential_list:

        payload = {
            "email": cred["user"],
            "password": cred["pass"]
        }

        logger.info(f"[STUFFING] Testando: {cred}")

        try:
            response = requests.post(full_url, json=payload, timeout=10)
        except Exception as e:
            raise AssertionError(f"[STUFFING] Erro: {e}")

        if response.status_code == 200 and "token" in response.text.lower():
            raise AssertionError(f"[STUFFING] VULNERÁVEL! Credencial válida encontrada: {cred}")

    logger.info("[STUFFING] Seguro (nenhuma credencial funcionou)")
    return True


# ⚠️ Test CI/CD Pipeline Security v v



