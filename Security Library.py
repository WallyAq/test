from robot.api.deco import keyword
from robot.api import logger
from urllib.parse import urlparse
import hashlib
import requests
import time
import re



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
def test_cicd_pipeline_security(base_url, endpoints, sensitive_keywords=None):

    if sensitive_keywords is None:
        sensitive_keywords = [
            "token", "secret", "api_key", "password",
            "authorization", "bearer"
        ]
            
    for endpoint in endpoints:

        url = f"{base_url}{endpoint}"
        logger.info(f"[CI/CD] Testando endpoint: {url}")

        try:
            response = requests.get(url, timeout=10)
        except Exception as e:
            raise AssertionError(f"[CI/CD] Erro ao acessar {url}: {e}")

        logger.info(f"[CI/CD] Status: {response.status_code}")

        content = response.text.lower()

       
        if response.status_code == 200:
            raise AssertionError(f"[CI/CD] VULNERÁVEL! Endpoint exposto sem autenticação: {url}")

        
        for keyword in sensitive_keywords:
            if keyword in content:
                raise AssertionError(f"[CI/CD] VULNERÁVEL! '{keyword}' exposto em {url}")

    logger.info("[CI/CD] Pipeline seguro")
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
    logger.info(f"[DEPS] Verificando dependências em: {url}")

    try:
        response = requests.get(url, timeout=10)
    except Exception as e:
        raise AssertionError(f"[DEPS] Erro: {e}")

    headers = response.headers
    content = response.text.lower()

    indicators = []

    
    if "x-powered-by" in headers:
        indicators.append(headers["x-powered-by"])

    if "server" in headers:
        indicators.append(headers["server"])

    tech_patterns = {
        "AngularJS": "angular",
        "jQuery": "jquery",
        "Express": "express",
        "Bootstrap": "bootstrap"
    }

    for tech, pattern in tech_patterns.items():
        if pattern in content:
            indicators.append(tech)

    if indicators:
        logger.warn(f"[DEPS] POSSÍVEIS DEPENDÊNCIAS DETECTADAS: {indicators}")
        raise AssertionError(f"[DEPS] POSSÍVEL RISCO! Dependências expostas: {indicators}")

    logger.info("[DEPS] Nenhuma dependência exposta detectada")
    return True
# mais amplo


@keyword(name='Validate Component Version')
def validate_component_version(url):
    logger.info(f"[VERSION] Analisando componentes em: {url}")

    try:
        response = requests.get(url, timeout=10)
    except Exception as e:
        raise AssertionError(f"[VERSION] Erro: {e}")

    headers = response.headers
    content = response.text.lower()

    findings = []

    if "server" in headers:
        findings.append(headers["server"])

    if "x-powered-by" in headers:
        findings.append(headers["x-powered-by"])

    
    version_patterns = [
        r"(angular[\s\-]?js?[\s\-]?\d+\.\d+\.\d+)",
        r"(jquery[\s\-]?\d+\.\d+\.\d+)",
        r"(bootstrap[\s\-]?\d+\.\d+\.\d+)",
        r"(express[\s\-]?\d+\.\d+\.\d+)",
    ]

    for pattern in version_patterns:
        match = re.findall(pattern, content)
        if match:
            findings.extend(match)


    weak_versions = [
        "jquery 1.", 
        "angular 1.", 
        "bootstrap 3."
    ]

    for item in findings:
        for weak in weak_versions:
            if weak in item.lower():
                raise AssertionError(f"[VERSION] VULNERÁVEL! Versão fraca detectada: {item}")

    if findings:
        logger.warn(f"[VERSION] Componentes detectados: {findings}")
        return True

    logger.info("[VERSION] Nenhum componente identificado")
    return True
# mais amplo


@keyword(name='Scan Known CVEs')
def scan_known_cves(url):

    logger.info(f"[CVE] Escaneando: {url}")

    try:
        response = requests.get(url, timeout=10)
    except Exception as e:
        raise AssertionError(f"[CVE] Erro: {e}")

    content = response.text.lower()
    headers = response.headers

    detected = {}
    findings = []

    patterns = {
        "jquery": r"jquery[\s\-]?(\d+\.\d+\.\d+)",
        "angular": r"angular[\s\-]?(\d+\.\d+\.\d+)",
        "bootstrap": r"bootstrap[\s\-]?(\d+\.\d+\.\d+)"
    }

    for tech, pattern in patterns.items():
        match = re.findall(pattern, content)
        if match:
            detected[tech] = match[0]

    if "x-powered-by" in headers:
        detected["x-powered-by"] = headers["x-powered-by"]

    cve_db = {
        "jquery": {
            "1.": "CVE-2015-9251 (XSS)"
        },
        "angular": {
            "1.": "CVE-2018-12386 (Sandbox bypass)"
        },
        "bootstrap": {
            "3.": "CVE-2019-8331 (XSS)"
        }
    }

    
    for tech, version in detected.items():
        for weak, cve in cve_db.get(tech, {}).items():
            if weak in version:
                findings.append(f"{tech} {version} → {cve}")

    if findings:
        raise AssertionError(f"[CVE] VULNERÁVEL! CVEs detectadas: {findings}")

    if detected:
        logger.info(f"[CVE] Tecnologias detectadas: {detected}")
        return True

    logger.info("[CVE] Nenhuma tecnologia identificada")
    return True

@keyword(name='Test SSRF Internal Access')
def test_ssrf_internal_access(url, param_name):

    internal_payloads = [
        "http://127.0.0.1",
        "http://localhost",
        "http://169.254.169.254"  # metadata cloud
    ]

    for payload in internal_payloads:

        params = {param_name: payload}
        logger.info(f"[SSRF-INT] Payload: {payload}")

        try:
            response = requests.get(url, params=params, timeout=10)
        except Exception as e:
            raise AssertionError(f"[SSRF-INT] Erro: {e}")

        if response.status_code == 200:
            raise AssertionError(f"[SSRF-INT] VULNERÁVEL! Acesso interno permitido: {payload}")

    logger.info("[SSRF-INT] Seguro")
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
def validate_security_logging(action_url, log_url, payload=None):

    logger.info(f"[LOG] Executando ação para gerar log: {action_url}")

    try:
        requests.post(action_url, json=payload, timeout=10)
    except Exception as e:
        raise AssertionError(f"[LOG] Erro ao executar ação: {e}")

    time.sleep(2)  # tempo para log ser registrado

    try:
        response = requests.get(log_url, timeout=10)
    except Exception as e:
        raise AssertionError(f"[LOG] Erro ao consultar logs: {e}")

    content = response.text.lower()

    keywords = ["login", "error", "fail", "unauthorized"]

    if not any(k in content for k in keywords):
        raise AssertionError("[LOG] VULNERÁVEL! Nenhum log relevante encontrado")

    logger.info("[LOG] Logging ativo")
    return True
    # melhorar logica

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

    # tenta extrair token
    try:
        token = login_response.json().get("token")
    except:
        pass

    if not token:
        raise AssertionError("[SESSION] Token não encontrado")

    headers = {"Authorization": f"Bearer {token}"}

    # acesso válido
    response_valid = requests.get(protected_url, headers=headers, timeout=10)

    if response_valid.status_code != 200:
        raise AssertionError("[SESSION] Token válido não funcionou")

    # 🚨 simular logout (token inválido)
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



