"""Menyegarkan data/loldrivers.csv dari basis data publik LOLDrivers (Apache-2.0).

Jalankan manual dari akar proyek hanya saat ingin memperbarui daftar hash driver:
  python alat/perbarui-loldrivers.py
"""
import csv
import io
import urllib.request

SUMBER = 'https://www.loldrivers.io/api/drivers.csv'
baris_csv = csv.DictReader(io.StringIO(urllib.request.urlopen(SUMBER, timeout=60).read().decode('utf-8')))
tercatat = {}
for r in baris_csv:
    jenis = 'malicious' if r['Category'].strip().lower() == 'malicious' else 'vulnerable'
    nama = (r['Tags'].split(',')[0].strip() or r['Id'])[:60]
    for h in r['KnownVulnerableSamples_SHA256'].split(','):
        h = h.strip().lower()
        if len(h) == 64 and (h not in tercatat or jenis == 'malicious'):
            tercatat[h] = (jenis, nama)

with open('data/loldrivers.csv', 'w', newline='', encoding='ascii', errors='replace') as f:
    penulis = csv.writer(f, lineterminator='\n')
    penulis.writerow(['sha256', 'kind', 'name'])
    for h in sorted(tercatat):
        penulis.writerow([h, *tercatat[h]])

print(len(tercatat), 'hash driver disimpan,', sum(1 for v in tercatat.values() if v[0] == 'malicious'), 'berbahaya')
