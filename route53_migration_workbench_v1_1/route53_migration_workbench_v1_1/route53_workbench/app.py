
import csv, io, json, re, threading, zipfile
from dataclasses import dataclass, asdict, field
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

try:
    import openpyxl
except Exception:
    openpyxl = None

APP_NAME = 'Route53 Migration Workbench V1.1'
DEFAULT_TTL = 300
SUPPORTED_TYPES = set('A AAAA CAA CNAME DS HTTPS MX NAPTR NS PTR SPF SRV SSHFP SVCB TLSA TXT'.split())
FQDN_VALUE_TYPES = {'CNAME','NS','PTR'}
BRAZIL_PUBLIC_SUFFIXES = {'com.br','net.br','org.br','ind.br','gov.br','edu.br','mil.br'}
COMMON_PUBLIC_SUFFIXES = {'co.uk','com.au','co.za'}
COLORS = {
    'bg':'#08111f','panel':'#0f1b2d','panel2':'#111f33','panel3':'#17263b','text':'#e5edf7','muted':'#94a3b8',
    'accent':'#34d399','accent2':'#60a5fa','warn':'#f59e0b','danger':'#ef4444','border':'#26364f','entry':'#020617'
}

def clean(v): return str(v or '').replace('\u00a0',' ').strip()
def strip_dot(v): return re.sub(r'\.+$','',clean(v))
def ensure_dot(v):
    s=clean(v); return s+'.' if s and not s.endswith('.') else s

def looks_like_domain(v):
    d=strip_dot(v).lower()
    return bool(re.match(r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$', d))

def registered_root(domain):
    d=strip_dot(domain).lower(); parts=[p for p in d.split('.') if p]
    if len(parts)<=2: return d
    suffix2='.'.join(parts[-2:]); suffix3='.'.join(parts[-3:])
    if suffix2 in BRAZIL_PUBLIC_SUFFIXES or suffix2 in COMMON_PUBLIC_SUFFIXES:
        return '.'.join(parts[-3:]) if len(parts)>=3 else d
    if suffix3 in BRAZIL_PUBLIC_SUFFIXES:
        return '.'.join(parts[-4:]) if len(parts)>=4 else d
    return '.'.join(parts[-2:])

def hostname_in_zone(name, zone):
    z=strip_dot(zone).lower(); n=clean(name).replace('http://','').replace('https://','').rstrip('/')
    if not n or n in {'@','.'} or re.match(r'^\.\w+',n): return ensure_dot(z)
    if n.endswith('.'): return ensure_dot(strip_dot(n))
    n=strip_dot(n); ln=n.lower()
    if ln==z or ln.endswith('.'+z): return ensure_dot(n)
    return ensure_dot(n+'.'+z)

def relative_name(fqdn, zone):
    f=strip_dot(fqdn).lower(); z=strip_dot(zone).lower()
    if f==z: return '@'
    if f.endswith('.'+z): return f[:-(len(z)+1)] or '@'
    return strip_dot(fqdn)

def quote_txt(raw):
    t=clean(raw)
    if (t.startswith('"') and t.endswith('"')) or (t.startswith("'") and t.endswith("'")): t=t[1:-1]
    t=t.replace('\\','\\\\').replace('"','\\"')
    chunks=[t[i:i+255] for i in range(0,len(t),255)] or ['']
    return ' '.join(f'"{c}"' for c in chunks)

def split_quoted(v): return re.findall(r'"((?:\\.|[^"])*)"', clean(v)) or None

def split_ns(raw):
    s=re.sub(r'\s+','',clean(raw)); pat=re.compile(r'((?:ns\d+|ns-\d+)\.[a-z0-9.-]+?\.(?:br|com|net|org|uk|ws|za)\.?)',re.I)
    parts=[ensure_dot(strip_dot(m.group(1))) for m in pat.finditer(s)]
    return parts or [ensure_dot(strip_dot(raw))]

def split_mx(raw):
    s=re.sub(r'\s+',' ',clean(raw)); pat=re.compile(r'(\d+)\s*([a-z0-9_-]+(?:\.[a-z0-9_-]+)+?)(?=\d+\s*[a-z0-9_-]+\.|$)',re.I)
    parts=[f'{m.group(1)} {ensure_dot(strip_dot(m.group(2)))}' for m in pat.finditer(s)]
    return parts or [s]

def compact_ipv4(v):
    s=clean(v)
    if not re.match(r'^\d{7,12}$',s): return None
    best=None
    def rec(pos,parts):
        nonlocal best
        if len(parts)==4:
            if pos==len(s): best=parts
            return
        for length in (3,2,1):
            if pos+length>len(s): continue
            seg=s[pos:pos+length]
            try: num=int(seg)
            except Exception: continue
            if num<=255 and (seg=='0' or str(num)==seg.lstrip('0')):
                rec(pos+length,parts+[str(num)])
                if best: return
    rec(0,[]); return '.'.join(best) if best else None

def values_for(record_type,raw):
    v=clean(raw)
    if not v: return ['']
    if record_type=='A': return [compact_ipv4(v) or v]
    if record_type in {'TXT','SPF'}:
        q=split_quoted(v); return [quote_txt(x) for x in q] if q else [quote_txt(v)]
    if record_type=='MX': return split_mx(v)
    if record_type=='NS': return split_ns(v)
    if record_type=='SRV':
        p=re.sub(r'\s+',' ',v).split()
        if len(p)>=4: p[3]=ensure_dot(strip_dot(p[3])); return [' '.join(p)]
    if record_type in FQDN_VALUE_TYPES: return [ensure_dot(strip_dot(v))]
    return [v]

@dataclass
class DnsRecord:
    source_sheet:str; source_row:int; source_zone:str; root_zone:str; name:str; ttl:int; type:str; value:str
    flags:list=field(default_factory=list); recommended_consolidate:bool=False; consolidate:bool=False; decision_reason:str=''
    def target_zone(self): return self.root_zone if self.consolidate else self.source_zone

class Parser:
    header_aliases={
        'name':['entrada','host','hostname','name','record','record name','subdomain','fqdn','domain name'],
        'type':['tipo','type','record type','rrtype'],
        'value':['conteudo','content','value','target','data','record value','rdata','answer'],
        'ttl':['ttl','time to live'],
        'domain':['domain','zone','zone name','dominio','domínio','domain zone','hosted zone'],
    }
    def __init__(self): self.records=[]; self.warnings=[]; self.skipped=[]
    def parse_file(self,path):
        path=Path(path); self.records=[]; self.warnings=[]; self.skipped=[]
        if path.suffix.lower() in ['.xlsx','.xlsm']:
            if openpyxl is None: raise RuntimeError('openpyxl is not installed. Run: pip install openpyxl')
            wb=openpyxl.load_workbook(path,data_only=True,read_only=True,keep_vba=path.suffix.lower()=='.xlsm')
            for ws in wb.worksheets:
                rows=[[cell for cell in row] for row in ws.iter_rows(values_only=True)]
                self._parse_rows(rows,ws.title,path.name)
        elif path.suffix.lower() in ['.csv','.tsv','.txt']:
            text=path.read_text(encoding='utf-8-sig',errors='replace')
            try: dialect=csv.Sniffer().sniff(text[:4096],delimiters=',;\t')
            except Exception: dialect=csv.excel
            self._parse_rows(list(csv.reader(io.StringIO(text),dialect)),path.stem,path.name)
        else: raise RuntimeError('Unsupported file type')
        self._recommend_consolidation(); return self.records
    def _norm(self,v):
        import unicodedata
        s=clean(v).lower(); s=''.join(ch for ch in unicodedata.normalize('NFD',s) if unicodedata.category(ch)!='Mn')
        return re.sub(r'[^a-z0-9]+',' ',s).strip()
    def _header(self,rows):
        for i,row in enumerate(rows[:60]):
            h=[self._norm(x) for x in row]
            def idx(names): return next((j for j,x in enumerate(h) if x in names),-1)
            m={k:idx(v) for k,v in self.header_aliases.items()}
            if m['type']>=0 and m['value']>=0: return i,m
        return None,None
    def _fallback_domain(self,sheet,file):
        s=strip_dot(sheet).lower(); f=strip_dot(Path(file).stem).lower()
        return s if looks_like_domain(s) else (f if looks_like_domain(f) else s)
    def _parse_rows(self,rows,sheet,file):
        source_zone=self._fallback_domain(sheet,file); header_row,m=self._header(rows)
        if m is None: self.warnings.append(f'{file}/{sheet}: no recognizable header row'); return
        for rno,row in enumerate(rows[header_row+1:],start=header_row+2):
            row=[clean(x) for x in row]
            if not row or all(x=='' for x in row): continue
            entry=row[m['name']] if m['name']>=0 and m['name']<len(row) else '@'
            ttl_raw=row[m['ttl']] if m['ttl']>=0 and m['ttl']<len(row) else ''
            typ=row[m['type']].upper() if m['type']<len(row) else ''
            value=' '.join(row[m['value']:] if m['value']>=0 else row[2:]).strip()
            domain=strip_dot(row[m['domain']]).lower() if m.get('domain',-1)>=0 and m['domain']<len(row) and row[m['domain']] else source_zone
            if typ not in SUPPORTED_TYPES and len(row)>=4 and re.match(r'^\d+$',row[1]) and row[2].upper() in SUPPORTED_TYPES:
                entry,ttl_raw,typ,value=row[0],row[1],row[2].upper(),' '.join(row[3:]).strip()
            elif typ not in SUPPORTED_TYPES and len(row)>=3 and row[1].upper() in SUPPORTED_TYPES:
                entry,typ,value=row[0],row[1].upper(),' '.join(row[2:]).strip()
            ttl=int(ttl_raw) if re.match(r'^\d+$',ttl_raw or '') else DEFAULT_TTL
            flags=[]
            if not domain: flags.append('Missing domain; sheet/file fallback used where possible')
            if not value: flags.append('Missing record value')
            if typ=='SOA': self.skipped.append(f'{file}/{sheet} row {rno}: skipped SOA; Route 53 creates SOA'); continue
            if typ and typ not in SUPPORTED_TYPES: self.skipped.append(f'{file}/{sheet} row {rno}: unsupported type {typ}'); continue
            if not typ: self.skipped.append(f'{file}/{sheet} row {rno}: missing type'); continue
            fqdn=hostname_in_zone(entry,domain)
            if typ=='NS' and strip_dot(fqdn).lower()==strip_dot(domain).lower(): self.skipped.append(f'{file}/{sheet} row {rno}: skipped apex NS for {domain}'); continue
            vals=values_for(typ,value)
            if typ=='A' and compact_ipv4(value): flags.append(f'Converted compact IPv4 {value} to {vals[0]}')
            if typ=='NS' and re.search(r'locaweb|localweb',value,re.I): flags.append('NS still points to Locaweb/localweb')
            if ttl==DEFAULT_TTL and not ttl_raw: flags.append('TTL missing; defaulted to 300')
            root=registered_root(domain)
            for val in vals: self.records.append(DnsRecord(f'{file}/{sheet}',rno,strip_dot(domain).lower(),root,fqdn,ttl,typ,val,list(flags)))
    def _recommend_consolidation(self):
        zones={r.source_zone for r in self.records}; roots={registered_root(z) for z in zones}
        for r in self.records:
            r.recommended_consolidate = r.source_zone != r.root_zone and r.root_zone in roots
            r.consolidate = r.recommended_consolidate
            r.decision_reason = 'Recommended: child zone under detected root' if r.recommended_consolidate else 'Root or standalone zone'

class Project:
    def __init__(self): self.records=[]; self.warnings=[]; self.skipped=[]; self.input_file=None
    def summary(self):
        roots=sorted({r.root_zone for r in self.records}); zones=sorted({r.source_zone for r in self.records}); targets=sorted({r.target_zone() for r in self.records})
        return {'input_file':self.input_file,'root_domains':len(roots),'source_zones':len(zones),'target_zones':len(targets),'records':len(self.records),'warnings':len(self.all_warnings()),'skipped':len(self.skipped)}
    def all_warnings(self): return self.warnings+self.skipped+[f'{r.source_sheet} row {r.source_row} {r.name} {r.type}: {f}' for r in self.records for f in r.flags]
    def groups(self):
        data={}
        for z in sorted({r.source_zone for r in self.records}):
            root=registered_root(z); recs=[r for r in self.records if r.source_zone==z]
            data.setdefault(root,[]).append({'source_zone':z,'records':len(recs),'recommended':any(r.recommended_consolidate for r in recs),'consolidate':any(r.consolidate for r in recs),'flags':len([f for r in recs for f in r.flags]),'reason':recs[0].decision_reason if recs else ''})
        return data
    def set_zone_consolidation(self,source_zone,consolidate,reason='Manual selection'):
        for r in self.records:
            if r.source_zone==source_zone:
                r.consolidate = bool(consolidate) and r.source_zone != r.root_zone
                r.decision_reason = reason if r.source_zone != r.root_zone else 'Root zone'
    def reset_recommendations(self,root=None):
        for r in self.records:
            if root is None or r.root_zone==root:
                r.consolidate=r.recommended_consolidate
                r.decision_reason='Restored recommendation' if r.recommended_consolidate else 'Root or standalone zone'
    def set_all_children(self,root,consolidate):
        for z in {r.source_zone for r in self.records if r.root_zone==root and r.source_zone!=root}:
            self.set_zone_consolidation(z,consolidate,'Bulk consolidate' if consolidate else 'Bulk separate')
    def group_records(self,target_zone):
        m={}
        for r in self.records:
            if r.target_zone()!=target_zone: continue
            name = r.name if r.target_zone()==r.source_zone else hostname_in_zone(relative_name(r.name,target_zone), target_zone)
            key=(name,r.ttl,r.type); m.setdefault(key,[])
            if r.value not in m[key]: m[key].append(r.value)
        return dict(sorted(m.items(),key=lambda kv:(kv[0][0],kv[0][2],kv[0][1])))
    def zone_text(self,target_zone):
        lines=[f'$ORIGIN {ensure_dot(target_zone)}',f'$TTL {DEFAULT_TTL}','; Generated by Route53 Migration Workbench','; Review validation report before importing','']
        for (name,ttl,typ),vals in self.group_records(target_zone).items():
            for val in vals: lines.append(f'{name.ljust(58)} {str(ttl).ljust(6)} IN {typ.ljust(6)} {val}')
        return '\n'.join(lines)+'\n'
    def inventory_csv(self):
        out=io.StringIO(); w=csv.writer(out); w.writerow(['source_zone','root_zone','target_zone','name','ttl','type','value','source_sheet','source_row','flags','decision_reason'])
        for r in self.records: w.writerow([r.source_zone,r.root_zone,r.target_zone(),r.name,r.ttl,r.type,r.value,r.source_sheet,r.source_row,' | '.join(r.flags),r.decision_reason])
        return out.getvalue()
    def audit_csv(self):
        out=io.StringIO(); w=csv.writer(out); w.writerow(['message'])
        for x in self.all_warnings(): w.writerow([x])
        return out.getvalue()
    def export_zip(self,path):
        targets=sorted({r.target_zone() for r in self.records})
        with zipfile.ZipFile(path,'w',compression=zipfile.ZIP_DEFLATED) as z:
            for zone in targets: z.writestr(f'zonefiles/{zone}.zone.txt',self.zone_text(zone))
            z.writestr('all_records_inventory.csv',self.inventory_csv()); z.writestr('warnings.csv',self.audit_csv()); z.writestr('project_summary.json',json.dumps(self.summary(),indent=2))
PROJECT=Project()

class ApiHandler(BaseHTTPRequestHandler):
    def _send(self,obj,code=200):
        b=json.dumps(obj, default=lambda o: asdict(o) if hasattr(o,'__dataclass_fields__') else str(o), indent=2).encode()
        self.send_response(code); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.path=='/api/health': self._send({'ok':True,'app':APP_NAME})
        elif self.path=='/api/summary': self._send(PROJECT.summary())
        elif self.path=='/api/groups': self._send(PROJECT.groups())
        elif self.path=='/api/warnings': self._send(PROJECT.all_warnings())
        elif self.path=='/api/records': self._send([asdict(r) for r in PROJECT.records[:5000]])
        else: self._send({'error':'not found'},404)
    def log_message(self,*args): pass

def start_api(port=8765):
    def run():
        try: ThreadingHTTPServer(('127.0.0.1',port),ApiHandler).serve_forever()
        except Exception: pass
    threading.Thread(target=run,daemon=True).start()

class ScrollFrame(tk.Frame):
    def __init__(self,parent,bg):
        super().__init__(parent,bg=bg)
        self.canvas=tk.Canvas(self,bg=bg,highlightthickness=0)
        self.scroll=ttk.Scrollbar(self,orient='vertical',command=self.canvas.yview)
        self.inner=tk.Frame(self.canvas,bg=bg)
        self.inner.bind('<Configure>',lambda e:self.canvas.configure(scrollregion=self.canvas.bbox('all')))
        self.canvas.create_window((0,0),window=self.inner,anchor='nw')
        self.canvas.configure(yscrollcommand=self.scroll.set)
        self.canvas.pack(side='left',fill='both',expand=True); self.scroll.pack(side='right',fill='y')
        self.canvas.bind_all('<MouseWheel>',lambda e:self.canvas.yview_scroll(int(-1*(e.delta/120)),'units'))

class App(tk.Tk):
    def __init__(self):
        super().__init__(); self.title(APP_NAME); self.geometry('1280x820'); start_api(); self.configure(bg=COLORS['bg']); self._style()
        self.nb=ttk.Notebook(self); self.nb.pack(fill='both',expand=True,padx=8,pady=8)
        self.import_tab=tk.Frame(self.nb,bg=COLORS['bg']); self.cons_tab=tk.Frame(self.nb,bg=COLORS['bg']); self.preview_tab=tk.Frame(self.nb,bg=COLORS['bg'])
        self.nb.add(self.import_tab,text='1 Import & Normalize'); self.nb.add(self.cons_tab,text='2 Consolidate Zones'); self.nb.add(self.preview_tab,text='3 Preview & Export')
        self.zone_vars={}; self._build_import(); self._build_cons(); self._build_preview()
    def _style(self):
        s=ttk.Style(); s.theme_use('clam')
        s.configure('.',background=COLORS['bg'],foreground=COLORS['text'],fieldbackground=COLORS['panel'],font=('Segoe UI',10))
        s.configure('TNotebook',background=COLORS['bg'],borderwidth=0); s.configure('TNotebook.Tab',background=COLORS['panel'],foreground=COLORS['text'],padding=(14,8)); s.map('TNotebook.Tab',background=[('selected',COLORS['panel3'])])
        s.configure('TButton',background=COLORS['panel3'],foreground=COLORS['text'],bordercolor=COLORS['border'],padding=(10,6)); s.map('TButton',background=[('active',COLORS['accent2'])])
        s.configure('TCombobox',fieldbackground=COLORS['entry'],background=COLORS['panel3'],foreground=COLORS['text'])
        s.configure('Vertical.TScrollbar',background=COLORS['panel3'],troughcolor=COLORS['bg'])
    def label(self,parent,text,size=10,color=None,bold=False):
        return tk.Label(parent,text=text,bg=parent['bg'],fg=color or COLORS['text'],font=('Segoe UI',size,'bold' if bold else 'normal'))
    def card(self,parent): return tk.Frame(parent,bg=COLORS['panel'],highlightbackground=COLORS['border'],highlightthickness=1,padx=14,pady=12)
    def _build_import(self):
        top=self.card(self.import_tab); top.pack(fill='x',padx=14,pady=14)
        self.label(top,'DNS Migration Workbench',18,bold=True).pack(anchor='w')
        self.label(top,'Import messy Locaweb-style DNS workbooks, normalize records, then decide which child zones consolidate into root Route 53 hosted zones.',10,COLORS['muted']).pack(anchor='w',pady=(4,10))
        ttk.Button(top,text='Open Excel/CSV DNS Export',command=self.open_file).pack(anchor='w')
        dash=tk.Frame(self.import_tab,bg=COLORS['bg']); dash.pack(fill='x',padx=14,pady=(0,10)); self.stat_labels={}
        for k in ['Root Domains','Source Zones','Target Zones','Records','Warnings','Skipped']:
            c=self.card(dash); c.pack(side='left',fill='x',expand=True,padx=4); self.label(c,k,9,COLORS['muted']).pack(anchor='w'); v=self.label(c,'0',22,COLORS['accent'],True); v.pack(anchor='w'); self.stat_labels[k]=v
        self.summary_var=tk.StringVar(value='No project loaded.'); self.label(self.import_tab,'Project Summary',12,bold=True).pack(anchor='w',padx=16)
        self.summary_text=tk.Text(self.import_tab,height=6,bg=COLORS['entry'],fg=COLORS['text'],insertbackground=COLORS['text'],relief='flat')
        self.summary_text.pack(fill='x',padx=14,pady=8)
        self.label(self.import_tab,'Warnings / Audit Trail',12,bold=True).pack(anchor='w',padx=16)
        self.warn_text=tk.Text(self.import_tab,wrap='word',height=18,bg=COLORS['entry'],fg=COLORS['text'],insertbackground=COLORS['text'],relief='flat')
        self.warn_text.pack(fill='both',expand=True,padx=14,pady=(8,14))
    def _build_cons(self):
        header=self.card(self.cons_tab); header.pack(fill='x',padx=14,pady=14)
        self.label(header,'Consolidation Decisions',18,bold=True).pack(anchor='w')
        self.label(header,'Use checkboxes to choose which child zones should be merged into each root hosted zone. Unchecked child zones remain separate Route 53 hosted zones.',10,COLORS['muted']).pack(anchor='w',pady=(4,0))
        self.cons_scroll=ScrollFrame(self.cons_tab,COLORS['bg']); self.cons_scroll.pack(fill='both',expand=True,padx=14,pady=(0,14))
    def _build_preview(self):
        bar=self.card(self.preview_tab); bar.pack(fill='x',padx=14,pady=14)
        self.label(bar,'Preview & Export',18,bold=True).pack(anchor='w')
        controls=tk.Frame(bar,bg=COLORS['panel']); controls.pack(fill='x',pady=(10,0)); self.target_var=tk.StringVar()
        self.target_combo=ttk.Combobox(controls,textvariable=self.target_var,width=55,state='readonly'); self.target_combo.pack(side='left'); self.target_combo.bind('<<ComboboxSelected>>',lambda e:self.refresh_preview())
        ttk.Button(controls,text='Refresh Preview',command=self.refresh_preview).pack(side='left',padx=8); ttk.Button(controls,text='Export ZIP Package',command=self.export_zip).pack(side='left')
        self.label(controls,'Local API: http://127.0.0.1:8765/api/summary',9,COLORS['muted']).pack(side='right')
        self.preview=tk.Text(self.preview_tab,wrap='none',bg=COLORS['entry'],fg='#bbf7d0',insertbackground=COLORS['text'],relief='flat',font=('Consolas',10))
        self.preview.pack(fill='both',expand=True,padx=14,pady=(0,14))
    def open_file(self):
        path=filedialog.askopenfilename(filetypes=[('DNS exports','*.xlsx *.xlsm *.csv *.tsv *.txt'),('All files','*.*')])
        if not path: return
        try:
            p=Parser(); p.parse_file(path); PROJECT.records,PROJECT.warnings,PROJECT.skipped,PROJECT.input_file=p.records,p.warnings,p.skipped,path; self.refresh_all(); messagebox.showinfo('Import complete',f'Imported {len(PROJECT.records)} record values.')
        except Exception as e: messagebox.showerror('Import failed',str(e))
    def refresh_all(self): self.refresh_stats(); self.refresh_import(); self.refresh_cards(); self.refresh_targets(); self.refresh_preview()
    def refresh_stats(self):
        s=PROJECT.summary(); mapping={'Root Domains':'root_domains','Source Zones':'source_zones','Target Zones':'target_zones','Records':'records','Warnings':'warnings','Skipped':'skipped'}
        for title,key in mapping.items(): self.stat_labels[title].config(text=str(s.get(key,0)))
    def refresh_import(self):
        self.summary_text.delete('1.0','end'); self.summary_text.insert('end',json.dumps(PROJECT.summary(),indent=2))
        self.warn_text.delete('1.0','end'); self.warn_text.insert('end','\n'.join(PROJECT.all_warnings()[:1500]) or 'No warnings')
    def clear_cards(self):
        for w in self.cons_scroll.inner.winfo_children(): w.destroy()
        self.zone_vars={}
    def refresh_cards(self):
        self.clear_cards(); groups=PROJECT.groups()
        if not groups:
            self.label(self.cons_scroll.inner,'Import a workbook to see consolidation decisions.',12,COLORS['muted']).pack(anchor='w',pady=10); return
        for root,children in groups.items(): self.make_root_card(root,children)
    def make_root_card(self,root,children):
        card=self.card(self.cons_scroll.inner); card.pack(fill='x',pady=8)
        root_records=sum(c['records'] for c in children); child_count=len([c for c in children if c['source_zone']!=root]); final_count=len(set([root]+[c['source_zone'] for c in children if c['source_zone']!=root and not c['consolidate']]))
        top=tk.Frame(card,bg=COLORS['panel']); top.pack(fill='x')
        self.label(top,root,15,COLORS['accent'],True).pack(side='left')
        self.label(top,f'  Source zones: {len(children)}   Child zones: {child_count}   Final hosted zones: {final_count}   Records: {root_records}',10,COLORS['muted']).pack(side='left',padx=10)
        btns=tk.Frame(card,bg=COLORS['panel']); btns.pack(fill='x',pady=(8,8))
        ttk.Button(btns,text='Consolidate All Children',command=lambda r=root:self.bulk(root,True)).pack(side='left')
        ttk.Button(btns,text='Keep All Children Separate',command=lambda r=root:self.bulk(root,False)).pack(side='left',padx=6)
        ttk.Button(btns,text='Restore Recommendations',command=lambda r=root:self.restore(root)).pack(side='left')
        for c in children:
            if c['source_zone']==root:
                rootrow=tk.Frame(card,bg=COLORS['panel2'],padx=10,pady=6); rootrow.pack(fill='x',pady=2)
                self.label(rootrow,f'🔵 Root zone: {c["source_zone"]}',10,COLORS['text'],True).pack(side='left')
                self.label(rootrow,f'{c["records"]} records · {c["flags"]} flags',9,COLORS['muted']).pack(side='right')
                continue
            row=tk.Frame(card,bg=COLORS['panel2'],padx=10,pady=5); row.pack(fill='x',pady=2)
            var=tk.BooleanVar(value=c['consolidate']); self.zone_vars[c['source_zone']]=var
            chk=tk.Checkbutton(row,variable=var,command=lambda z=c['source_zone'],v=var:self.toggle_checkbox(z,v),bg=COLORS['panel2'],activebackground=COLORS['panel2'],fg=COLORS['text'],selectcolor=COLORS['entry'],text='')
            chk.pack(side='left')
            status='🟢 Consolidate into root' if c['consolidate'] else '🟡 Keep separate hosted zone'
            self.label(row,c['source_zone'],10,COLORS['text']).pack(side='left',padx=(4,12))
            self.label(row,status,9,COLORS['accent'] if c['consolidate'] else COLORS['warn']).pack(side='left')
            self.label(row,f'{c["records"]} records · {c["flags"]} flags · {c.get("reason","")}',9,COLORS['muted']).pack(side='right')
    def toggle_checkbox(self,zone,var): PROJECT.set_zone_consolidation(zone,var.get(),'Manual checkbox selection'); self.refresh_stats(); self.refresh_cards(); self.refresh_targets(); self.refresh_preview()
    def bulk(self,root,val): PROJECT.set_all_children(root,val); self.refresh_all()
    def restore(self,root): PROJECT.reset_recommendations(root); self.refresh_all()
    def refresh_targets(self):
        targets=sorted({r.target_zone() for r in PROJECT.records}); self.target_combo['values']=targets
        if targets and self.target_var.get() not in targets: self.target_var.set(targets[0])
    def refresh_preview(self):
        self.preview.delete('1.0','end'); z=self.target_var.get()
        if z: self.preview.insert('end',PROJECT.zone_text(z))
    def export_zip(self):
        if not PROJECT.records: messagebox.showwarning('Nothing to export','Import a workbook first.'); return
        path=filedialog.asksaveasfilename(defaultextension='.zip',filetypes=[('ZIP package','*.zip')],initialfile='route53_migration_package.zip')
        if not path: return
        PROJECT.export_zip(path); messagebox.showinfo('Export complete',f'Created {path}')
if __name__=='__main__': App().mainloop()
