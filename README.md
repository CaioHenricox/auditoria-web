# Auditoria HTTP defensiva

Aplicação Python com CLI e interface Tkinter para revisar configuração HTTP em
ativos próprios, locais ou autorizados. A coleta usa somente GET, HEAD e OPTIONS.
O programa não envia TRACE nem outros métodos, não envia payloads, não realiza
brute force/fuzzing e não tenta contornar controles.

## Executar

Requisitos: Python 3. Crie e ative um ambiente virtual na pasta do projeto:

```bash
python -m venv .venv
```

No Windows (Git Bash):

```bash
source .venv/Scripts/activate
```

No Linux/macOS:

```bash
source .venv/bin/activate
```

Instale a dependência e inicie a interface gráfica:

```bash
python -m pip install requests
python audit_gui.py
```

Para usar a CLI, informe uma URL dentro do seu escopo autorizado:

```bash
python audit_headers.py https://SEU-SITE-AUTORIZADO
```

A GUI requer Tkinter, normalmente incluído na instalação do Python.

## Módulos

- `headers.py`, `cookies.py`, `tls.py`, `csp.py`, `cors.py`, `cache.py` e
  `content.py`: analisam políticas HTTP e metadados observados.
- `redirects.py`, `fingerprint.py` e `methods.py`: resumem redirecionamentos,
  sinais públicos e métodos anunciados. `methods.py` só solicita HEAD e OPTIONS.
- `risk.py`: pontuação heurística agregada por severidade e estimativas CVSS,
  não equivalente a CVSS.
- `report.py`: exportação JSON, CSV, HTML e PDF (PDF textual básico, sem fontes
  externas).
- `architecture.py`: fachada de auditoria, logging e histórico local.
- `audit_headers.py`: CLI e compatibilidade do relatório.
- `audit_gui.py`: GUI com abas, busca, filtro, progresso e exportação.

## Limites e interpretação

- A validação TLS do `requests` permanece habilitada. São exibidos apenas os
  detalhes de certificado e da sessão negociada que a API TLS local disponibiliza.
  Versões e cifras alternativas não são sondadas: isso exigiria tentativas
  ativas adicionais. A API padrão também pode não expor o algoritmo de assinatura
  nem a cadeia completa em todos os transports.
- Caminhos de triagem são GETs de leitura com redirects desabilitados, corpo
  limitado e respostas sempre fechadas. Métodos auxiliares só são consultados se
  o hostname final e os saltos observados permanecerem no hostname inicial.
- Os indicadores de CDN, proxy, WAF e framework são hipóteses baseadas em
  cabeçalhos e metadados públicos; não confirmam tecnologia nem vulnerabilidade.
- O score combina severidades com uma soma limitada a 100. Não é uma avaliação
  CVSS, certificação OWASP ou garantia de segurança. ASVS, Top 10 e CWE servem
  como referências de triagem; o mapeamento deve ser validado no contexto.
- O histórico local guarda apenas data, hostname, nível, score e contagem de
  achados; não armazena cabeçalhos, cookies nem conteúdo de resposta.

Use apenas dentro do escopo autorizado e confirme manualmente os resultados.

## Testes

```bash
python -m unittest discover -s tests -v
```
