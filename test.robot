*** Settings ***
Documentation     Suite completa de testes de segurança OWASP Juice Shop
Library           Security Library.py
Library           Collections

*** Variables ***
${BASE_URL}           http://localhost:3000
${LOGIN}              /rest/user/login
${SEARCH}             /rest/products/search
${PRODUCTS}           /rest/products
${LOGS}               /api/Logs

${EMAIL}              admin@juice-sh.op
${WRONG_PASS}         senhaerrada

${SQLI_EMAIL}         ' OR 1=1--
${SQLI_PASS}          teste

${LDAP_USER}          *)(uid=*))(|(uid=*
${LDAP_PASS}          x

${CALLBACK}           https://webhook.site/teste

*** Test Cases ***

CT01 - Validar HTTPS
    [Tags]    cryptographic
    Should Use HTTPS
    ...    ${BASE_URL}


CT02 - Testar SQL Injection
    [Tags]    injection
    Explorar SQL Injection
    ...    ${BASE_URL}
    ...    ${LOGIN}
    ...    ${SQLI_EMAIL}
    ...    ${SQLI_PASS}


CT03 - Testar LDAP Injection
    [Tags]    injection
    Test LDAP Injection
    ...    ${BASE_URL}
    ...    ${LOGIN}
    ...    ${LDAP_USER}
    ...    ${LDAP_PASS}


CT04 - Testar NoSQL Injection
    [Tags]    injection
    Test NoSQL Injection
    ...    ${BASE_URL}
    ...    ${LOGIN}


CT05 - Testar Command Injection
    [Tags]    injection

    @{payloads}=    Create List
    ...    ;cat /etc/passwd
    ...    && whoami
    ...    | id

    Test Command Injection
    ...    ${BASE_URL}${SEARCH}
    ...    q
    ...    ${payloads}
    ...    ;sleep 5


CT06 - Validar Exposição de Dados
    [Tags]    crypto
    Validate Sensitive Data Exposure
    ...    ${BASE_URL}${PRODUCTS}


CT07 - Testar Rate Limiting
    [Tags]    insecure-design
    Test Rate Limiting
    ...    ${BASE_URL}${LOGIN}
    ...    POST
    ...    {"email":"${EMAIL}","password":"${WRONG_PASS}"}
    ...    requests_count=25


CT08 - Proteção Contra Brute Force
    [Tags]    auth
    Test Brute Force Protection
    ...    ${BASE_URL}
    ...    ${LOGIN}
    ...    ${EMAIL}
    ...    ${WRONG_PASS}
    ...    10


CT09 - Workflow Enforcement
    [Tags]    business-logic
    Validate Workflow Enforcement
    ...    ${BASE_URL}/rest/basket/checkout
    ...    POST
    ...    {"basketId":1}
    ...    401


CT10 - SSRF Interno
    [Tags]    ssrf
    Test SSRF Internal Access
    ...    ${BASE_URL}/rest/saveLoginIp
    ...    ip


CT11 - SSRF Externo
    [Tags]    ssrf
    Test SSRF External Callback
    ...    ${BASE_URL}/rest/saveLoginIp
    ...    ip
    ...    ${CALLBACK}


CT12 - Sanitização de URL
    [Tags]    ssrf
    Validate URL Input Sanitization
    ...    ${BASE_URL}/rest/saveLoginIp
    ...    ip


CT13 - Dependências Vulneráveis
    [Tags]    components
    Check Dependency Vulnerabilities
    ...    ${BASE_URL}


CT14 - Versões Fracas
    [Tags]    components
    Validate Component Version
    ...    ${BASE_URL}


CT15 - Scan de CVEs
    [Tags]    components
    Scan Known CVEs
    ...    ${BASE_URL}


CT16 - Logging de Segurança
    [Tags]    monitoring
    Validate Security Logging
    ...    ${BASE_URL}${LOGIN}
    ...    ${BASE_URL}${LOGS}
    ...    {"email":"${EMAIL}","password":"errado"}


CT17 - Logs de Falhas
    [Tags]    monitoring
    Check Log for Failed Logins
    ...    ${BASE_URL}${LOGIN}
    ...    ${BASE_URL}${LOGS}
    ...    ${EMAIL}
    ...    ${WRONG_PASS}


CT18 - Sistema de Alertas
    [Tags]    monitoring
    Validate Alerting Mechanism
    ...    ${BASE_URL}${LOGIN}
    ...    ${BASE_URL}${LOGS}
    ...    ${EMAIL}
    ...    ${WRONG_PASS}
    ...    8


CT19 - Integridade de Arquivo
    [Tags]    integrity
    Validate File Integrity
    ...    ${BASE_URL}/ftp/package.json.bak
    ...    HASH_ESPERADO_AQUI
    ...    sha256


CT20 - Update Sem Assinatura
    [Tags]    integrity
    Check Unsigned Updates
    ...    ${BASE_URL}/api/Updates
    ...    {"version":"2.0"}