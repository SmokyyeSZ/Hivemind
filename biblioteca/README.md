# Biblioteca Local de Estudo — HIVEMIND

Coloque nesta pasta seus arquivos técnicos reais para indexação sob demanda em `hivemind_cortex.db` (SQLite FTS5 com Contextual BM25 `[Fonte | Tipo | Seção]`):

- Formatos suportados: `.pdf` (via `pdftotext`), `.md`, `.txt`, `.rst`, `.json` (exceto `fontes_confiaveis.json` e este `README.md`).
- Subpastas são percorridas recursivamente; arquivos inalterados (mesmo SHA-256) são ignorados na reindexação.
- A allowlist de documentação web confiável é configurável em `biblioteca/fontes_confiaveis.json`.

Comandos CLI:

```bash
python3 main.py estudar biblioteca
python3 main.py estudar ferramentas
python3 main.py estudar buscar "consulta tecnica"
python3 main.py estudar tema "consulta tecnica" --destilar
```
