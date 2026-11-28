"""Canonical exports for both API and CLI, including a standalone HTML report."""
import csv
import html
import io
import json

class OutputFormatter:
    @staticmethod
    def to_json(results, indent=2):
        return json.dumps(results, indent=indent, ensure_ascii=False)

    @staticmethod
    def to_ndjson(results):
        return '\n'.join(json.dumps(r, ensure_ascii=False) for r in results)

    @staticmethod
    def to_csv(results):
        rows = []
        for row in results:
            flat = {}
            for key, value in row.items():
                if isinstance(value, dict):
                    for subkey, subvalue in value.items():
                        flat[f'{key}_{subkey}'] = json.dumps(subvalue, ensure_ascii=False) if isinstance(subvalue, (list, dict)) else subvalue
                else:
                    flat[key] = json.dumps(value, ensure_ascii=False) if isinstance(value, list) else value
            rows.append(flat)
        keys = list(dict.fromkeys(k for row in rows for k in row))
        def cell(value):
            if isinstance(value, str) and value.lstrip().startswith(('=', '+', '-', '@', '\t', '\r', '\n')):
                return "'" + value
            return value
        out = io.StringIO(newline='')
        writer = csv.DictWriter(out, fieldnames=keys)
        writer.writeheader()
        writer.writerows({k: cell(v) for k, v in row.items()} for row in rows)
        return out.getvalue()

    @staticmethod
    def to_html(payload):
        esc = lambda value: html.escape(str(value), quote=True)
        results = payload.get('results', {})
        rows = []
        for host, data in sorted(results.items()):
            cells = [host, ', '.join(data.get('addresses') or [data.get('ip', '')]),
                     data.get('org', ''), data.get('accessibility', {}).get('status', 'detected'),
                     ', '.join(map(str, data.get('ports', []))),
                     ', '.join(map(str, data.get('historical_ports', []))),
                     data.get('ssl', {}).get('expires', ''),
                     data.get('takeover', {}).get('confidence', '') if data.get('takeover') else '']
            rows.append('<tr>' + ''.join('<td>' + esc(v) + '</td>' for v in cells) + '</tr>')
        embedded = json.dumps(payload, ensure_ascii=False).replace('&', '\\u0026').replace('<', '\\u003c').replace('>', '\\u003e')
        return '''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Subdomain report</title><style>body{font:15px system-ui;margin:2rem;color:#192238;background:#f7f9fc}table{border-collapse:collapse;background:white;width:100%}th,td{text-align:left;border:1px solid #ddd;padding:8px;vertical-align:top}th{cursor:pointer}pre{white-space:pre-wrap;overflow-wrap:anywhere}button{padding:8px;margin:8px 8px 16px 0}.table{overflow:auto}</style>
<h1>Subdomain report: ''' + esc(payload.get('domain', '')) + '''</h1><p>Status: ''' + esc(payload.get('status', 'complete')) + '''. Historical ports are separate from current connection evidence. Takeover findings are suspected, not proof of claimability.</p>
<button id="json">Download full JSON</button><div class="table"><table><thead><tr>''' + ''.join('<th>' + v + '</th>' for v in ['Host', 'Addresses', 'Organisation', 'Accessibility', 'Active ports', 'Historical ports', 'Certificate expiry', 'Takeover evidence']) + '''</tr></thead><tbody>''' + ''.join(rows) + '''</tbody></table></div>
<details><summary>All findings, DNS records, registration data and errors</summary><pre>''' + esc(json.dumps(payload, indent=2, ensure_ascii=False)) + '''</pre></details>
<script type="application/json" id="report-data">''' + embedded + '''</script><script>
const data=JSON.parse(document.getElementById('report-data').textContent);
document.getElementById('json').onclick=()=>{const u=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:'application/json'}));const a=document.createElement('a');a.href=u;a.download=(data.domain||'scan')+'_report.json';a.click();setTimeout(()=>URL.revokeObjectURL(u),1000)};
document.querySelectorAll('th').forEach((th,i)=>th.onclick=()=>{const body=document.querySelector('tbody');const rows=[...body.rows];rows.sort((a,b)=>a.cells[i].textContent.localeCompare(b.cells[i].textContent,undefined,{numeric:true}));const f=document.createDocumentFragment();rows.forEach(r=>f.append(r));body.append(f)});
</script></html>'''

    @classmethod
    def export(cls, payload, fmt):
        rows = list(payload.get('results', {}).values())
        if fmt == 'json':
            return cls.to_json(payload), 'application/json'
        if fmt == 'ndjson':
            metadata = {k: v for k, v in payload.items() if k != 'results'}
            # The metadata line keeps its own record type; the snapshot's does not win.
            return cls.to_ndjson([{**metadata, 'type': 'metadata'}, *rows]), 'application/x-ndjson'
        if fmt == 'csv':
            return cls.to_csv(rows), 'text/csv'
        if fmt == 'html':
            return cls.to_html(payload), 'text/html'
        if fmt == 'txt':
            return f"Subdomain report: {payload.get('domain', '')}\nStatus: {payload.get('status', '')}\n\n" + cls.to_json(payload), 'text/plain'
        raise ValueError('Unsupported output format')

    @classmethod
    def format(cls, results, fmt='json'):
        if fmt == 'json': return cls.to_json(results)
        if fmt == 'ndjson': return cls.to_ndjson(results)
        if fmt == 'csv': return cls.to_csv(results)
        raise ValueError('Unsupported output format')
