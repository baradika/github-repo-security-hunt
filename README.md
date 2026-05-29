# GitHub SECURITY.md Scraper

CLI Python untuk mencari repository GitHub publik yang:

- punya stars di atas ambang tertentu
- di-push dalam N hari terakhir
- tidak archived
- tidak fork secara default
- punya `SECURITY.md` yang benar-benar ada di repository

Tool ini memakai GitHub REST API saja. Tidak clone repository, tidak scrape HTML, dan tidak download full source repo.

## Fitur

- Search repository via `/search/repositories`
- Recursive sharding untuk mengatasi batas 1000 hasil per query GitHub Search
- Verifikasi `SECURITY.md` repo-local via `/repos/{owner}/{repo}/contents/{path}`
- Output ke `JSONL`, `CSV`, dan `summary.json`
- Cache search dan hasil check di `.cache/github-security-md-scan/`
- Resume support dengan `--resume`
- Incremental write: hasil yang sudah ketemu langsung ditulis ke report
- Filter language dengan `--language`
- Limit jumlah kandidat dengan `--max-repos`

## Requirements

- Python 3.11+
- Dependency:
  - `requests`

Install:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Authentication

Set `GITHUB_TOKEN` untuk dapat rate limit yang lebih tinggi:

```bash
export GITHUB_TOKEN=ghp_xxx
```

Kalau token tidak ada, tool tetap jalan, tapi GitHub API akan jauh lebih cepat kena rate limit.

## Cara Pakai

Contoh dasar:

```bash
python3 github_securitymd_scraper.py scan \
  --min-stars 500 \
  --days 30 \
  --out results/security-md-repos \
  --resume
```

Contoh filter language:

```bash
python3 github_securitymd_scraper.py scan \
  --min-stars 500 \
  --days 30 \
  --language PHP \
  --out results/php-security-md-repos \
  --resume
```

Contoh beberapa language:

```bash
python3 github_securitymd_scraper.py scan \
  --min-stars 500 \
  --days 30 \
  --language PHP \
  --language Python \
  --language Go \
  --out results/multi-lang-security-md-repos \
  --resume
```

Contoh batasi jumlah kandidat:

```bash
python3 github_securitymd_scraper.py scan \
  --min-stars 500 \
  --days 30 \
  --language PHP \
  --max-repos 100 \
  --out results/php-security-md-repos \
  --resume
```

## Opsi CLI

```text
scan
  --min-stars INT
  --days INT
  --language VALUE          # bisa diulang
  --max-repos INT
  --out PATH_PREFIX
  --include-forks true|false
  --include-archived true|false
  --resume
  --force-refresh
  --sort updated|stars
  --delay-seconds FLOAT
```

## SECURITY.md yang Dicek

Tool hanya menghitung `SECURITY.md` jika file itu ada di repository pada salah satu path berikut:

- `SECURITY.md`
- `.github/SECURITY.md`
- `docs/SECURITY.md`

Inherited org-level policy tidak dihitung kalau file tersebut tidak ada di repo itu sendiri.

## Output

Jika `--out results/php-security-md-repos`, maka outputnya:

- `results/php-security-md-repos.jsonl`
- `results/php-security-md-repos.csv`
- `results/php-security-md-repos.summary.json`

Field utama hasil:

- `full_name`
- `html_url`
- `description`
- `stargazers_count`
- `forks_count`
- `open_issues_count`
- `language`
- `topics`
- `license`
- `pushed_at`
- `updated_at`
- `created_at`
- `default_branch`
- `archived`
- `fork`
- `security_md_path`
- `security_md_url`
- `owner_login`
- `owner_type`

`summary.json` juga menyimpan:

- jumlah kandidat ditemukan
- jumlah kandidat yang sudah diproses
- jumlah repo dengan `SECURITY.md`
- jumlah repo tanpa `SECURITY.md`
- total API request
- status rate limit terakhir
- top languages
- top owners/orgs
- daftar link repo hasil match

## Cache dan Resume

Cache disimpan di:

```text
.cache/github-security-md-scan/
```

Isi cache:

- hasil search per shard
- hasil check `SECURITY.md` per repository

Gunakan:

- `--resume` untuk pakai cache lama
- `--force-refresh` untuk abaikan cache dan fetch ulang

Output report tetap dibuat ulang di setiap run supaya tidak duplikat, tetapi data API bisa tetap diambil dari cache.

## Rate Limit

Tool ini:

- membaca `X-RateLimit-Remaining`
- sleep sampai `X-RateLimit-Reset` saat remaining = 0
- retry untuk `403`, `429`, dan throttling / secondary rate limit
- memberi jeda kecil antar request
- menulis progress log yang jelas

Kalau scan besar tanpa `GITHUB_TOKEN`, runtime bisa sangat lama.

## Apa yang Perlu Di-commit

Biasanya yang perlu masuk repo:

- `github_securitymd_scraper.py`
- `requirements.txt`
- `README.md`
- `.gitignore`

Biasanya jangan di-commit:

- `.cache/`
- `__pycache__/`
- `results/`
- file `.pyc`
- token, env file, atau artefak hasil scan sementara

Kalau memang mau publish contoh hasil scan, commit 1-2 file sample yang disengaja, bukan seluruh cache dan seluruh hasil eksperimen.

## Git Add Rekomendasi

Untuk commit source code saja:

```bash
git add github_securitymd_scraper.py requirements.txt README.md .gitignore
```

Kalau mau ikut commit satu contoh hasil scan:

```bash
git add github_securitymd_scraper.py requirements.txt README.md .gitignore
git add results/example-security-md-repos.jsonl results/example-security-md-repos.csv results/example-security-md-repos.summary.json
```
