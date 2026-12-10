import { useEffect, useRef, useState } from 'react'
import { Navigate, useParams } from 'react-router-dom'
import { api } from '../api'
import { Icon } from '../components/Icon'
import { Crumbs, PageTitle } from '../components/Layout'
import ScanTerminal from '../components/Term'
import { PostmanTable } from '../components/ReportTables'
import { Banner, Empty, StateBadge, Tabs, useProject, usePoll } from '../components/ui'

const RUNNING = ['queued', 'running']

/** Shows the latest scan of `kind` for this project, and keeps polling it while it runs. Every
    Extra tools page uses this (separate scan kinds from EPT/Web App PT, nothing shared). */
function useLatestScan(id, kind) {
  const [scan, setScan] = useState(null)
  const [tab, setTab] = useState('result')
  useEffect(() => { setScan(null); api.listScans(id, kind).then((l) => { if (l[0]) { setScan(l[0]); setTab(l[0].state === 'done' ? 'result' : 'terminal') } }).catch(() => {}) }, [id, kind])
  const running = scan && RUNNING.includes(scan.state)
  usePoll(async () => { if (scan) setScan(await api.getScan(scan.id)) }, 1200, [scan?.id], !!running)
  useEffect(() => { if (scan && !running && scan.state === 'done') setTab('result') }, [running, scan?.state]) // eslint-disable-line
  return { scan, setScan, tab, setTab, running }
}

/** /p/:id/extra has no page of its own (the tools are listed on the project overview), but the
    breadcrumb and old bookmarks point at it, so send it to the overview instead of a 404. */
export function ExtraIndex() {
  const { id } = useParams()
  return <Navigate to={`/p/${id}`} replace />
}

function Crumb({ id, project, label }) {
  return <Crumbs items={[{ label: 'Projects', to: '/' }, { label: project?.name || '…', to: `/p/${id}` }, { label: 'Extra useful tools', to: `/p/${id}/extra` }, { label }]} />
}

function FilePicker({ label, hint, files, onChange, multiple = true, accept = '.json,application/json' }) {
  const ref = useRef(null)
  return (
    <div>
      <span className="label">{label}</span>
      <div className="flex flex-wrap items-center gap-2">
        <button type="button" className="btn-ghost inline-flex items-center gap-2" onClick={() => ref.current?.click()}>
          <Icon name="upload" size={15} />Choose file{multiple ? 's' : ''}
        </button>
        <input ref={ref} type="file" accept={accept} multiple={multiple} hidden
          onChange={(e) => { const picked = Array.from(e.target.files || []); onChange(multiple ? [...files, ...picked] : picked.slice(0, 1)); e.target.value = '' }} />
        {hint && <span className="text-xs text-faint">{hint}</span>}
      </div>
      {files.length > 0 && (
        <ul className="mt-2 flex flex-wrap gap-1.5">
          {files.map((f, i) => (
            <li key={i} className="inline-flex items-center gap-1.5 rounded border border-line bg-raised px-2 py-1 text-xs text-ink">
              <Icon name="file" size={13} />{f.name}
              <button type="button" className="text-faint hover:text-crit" onClick={() => onChange(files.filter((_, j) => j !== i))} aria-label={`Remove ${f.name}`}>
                <Icon name="x" size={12} />
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

// ------------------------------------------------------------------------------ Postman
export function PostmanPage() {
  const { id } = useParams()
  const project = useProject(id)
  const { scan, setScan, tab, setTab, running } = useLatestScan(id, 'postman')
  const [collections, setCollections] = useState([])
  const [environments, setEnvironments] = useState([])
  const [error, setError] = useState('')

  async function run() {
    setError('')
    try { const s = await api.extra.postman(id, collections, environments); setScan(s); setTab('terminal') } catch (e) { setError(e.message) }
  }

  const r = scan?.result_json
  const rows = r?.rows || []
  const notes = r?.notes?.lines || []

  return (
    <>
      <Crumb id={id} project={project} label="Postman endpoint lister" />
      <PageTitle title="Postman endpoint lister" sub="Upload a Postman collection (and, usually, its environment file) and get one deduplicated table of every method + URL, with variables resolved." />
      <div className="card mb-6 space-y-4 p-4">
        <FilePicker label="Collection file(s)" hint="Exported from Postman as collection.json. You can add more than one." files={collections} onChange={setCollections} />
        <FilePicker label="Environment / globals file(s) (optional)" hint="Resolves {{variables}} into real URLs. Different collections can use different environments — upload them all." files={environments} onChange={setEnvironments} />
        <div className="flex flex-wrap items-center gap-2">
          <button className="btn-primary" onClick={run} disabled={running || collections.length === 0}>{running ? 'Reading…' : 'List endpoints'}</button>
          {running && <button className="btn-ghost" onClick={() => api.cancelScan(scan.id)}>Stop</button>}
        </div>
        {error && <p className="text-sm text-crit">{error}</p>}
      </div>

      {!scan ? <Empty mood="sleep" title="No results yet">Add a collection file above (and its environment, if you have one) and click List endpoints.</Empty> : (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <StateBadge state={scan.state} />
            {scan.state === 'done' && rows.length > 0 && <a className="btn-primary" href={api.exportScanUrl(scan.id)} download>Download Excel</a>}
          </div>
          {scan.error && <Banner kind="error" title="Couldn’t build the endpoint list">{scan.error}</Banner>}
          <Tabs tabs={[{ id: 'result', label: 'Results', count: rows.length || undefined }, { id: 'terminal', label: 'Terminal output' }]} value={tab} onChange={setTab} />
          {tab === 'terminal' && <ScanTerminal scanId={scan.id} channels={scan.channels} rows={22} />}
          {tab === 'result' && (
            running ? <Empty mood="wait" title="Reading the collection…">The table appears as soon as it’s ready.</Empty>
              : rows.length === 0 ? <Empty title="No endpoints found">The file(s) parsed, but no requests were found.</Empty>
                : <div className="space-y-3">
                  <p className="text-sm text-mute">{r.total} unique endpoint{r.total === 1 ? '' : 's'}{r.unresolved_count > 0 ? ` · ${r.unresolved_count} with an unresolved {{variable}}` : ''}.</p>
                  {notes.length > 0 && (
                    <Banner kind={r.unresolved_count > 0 ? 'warn' : 'info'} title="Notes">
                      {notes.map((l, i) => <span key={i} className="block">{l}</span>)}
                    </Banner>
                  )}
                  <PostmanTable rows={rows} />
                </div>
          )}
        </div>
      )}
    </>
  )
}

// ------------------------------------------------------------------------------ jwt_tool
const MODES = [
  { id: 'decode', label: 'Decode only', live: false },
  { id: 'pb', label: 'Playbook scan', live: true },
  { id: 'er', label: 'Forced errors scan', live: true },
  { id: 'cc', label: 'Fuzz common claims', live: true },
  { id: 'at', label: 'All tests', live: true },
  { id: 'crack', label: 'Crack the secret', live: false },
]

function KvTable({ obj, empty }) {
  const entries = Object.entries(obj || {})
  if (!entries.length) return <p className="text-sm text-faint">{empty}</p>
  return (
    <table className="w-full text-sm">
      <tbody>{entries.map(([k, v]) => (
        <tr key={k} className="border-t border-line"><td className="py-1.5 pr-4 font-mono text-xs text-mute">{k}</td><td className="py-1.5 font-mono text-xs text-ink">{String(v)}</td></tr>
      ))}</tbody>
    </table>
  )
}

export function JwtToolPage() {
  const { id } = useParams()
  const project = useProject(id)
  const { scan, setScan, tab, setTab, running } = useLatestScan(id, 'jwt')
  const [token, setToken] = useState('')
  const [mode, setMode] = useState('decode')
  const [targetUrl, setTargetUrl] = useState('')
  const [placement, setPlacement] = useState('cookie')
  const [placementHeader, setPlacementHeader] = useState('')
  const [placementPrefix, setPlacementPrefix] = useState('')
  const [extraHeaders, setExtraHeaders] = useState('')
  const [canary, setCanary] = useState('')
  const [crackPassword, setCrackPassword] = useState('')
  const [dictFile, setDictFile] = useState(null)
  const [error, setError] = useState('')
  const live = MODES.find((m) => m.id === mode)?.live

  async function run() {
    setError('')
    try {
      const s = await api.extra.jwt(id, {
        token, mode, target_url: targetUrl, placement, placement_header: placementHeader,
        placement_prefix: placementPrefix, extra_headers: extraHeaders, canary, crack_password: crackPassword,
      }, dictFile)
      setScan(s); setTab('terminal')
    } catch (e) { setError(e.message) }
  }

  const r = scan?.result_json

  return (
    <>
      <Crumb id={id} project={project} label="jwt_tool" />
      <PageTitle title="jwt_tool" sub="Decode, attack and crack JSON Web Tokens. The best-case default (Playbook scan) also tests the token against common weak secrets. Full options are in Settings → jwt_tool." />
      <div className="card mb-6 space-y-4 p-4">
        <div>
          <span className="label">JWT</span>
          <textarea className="input font-mono text-[13px]" rows={3} spellCheck={false} placeholder="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...."
            value={token} onChange={(e) => setToken(e.target.value)} disabled={running} />
        </div>
        <div>
          <span className="label">Mode</span>
          <div className="seg">
            {MODES.map((m) => <button key={m.id} className={`seg-btn ${mode === m.id ? 'seg-on' : ''}`} onClick={() => setMode(m.id)} disabled={running}>{m.label}</button>)}
          </div>
        </div>

        {live && (
          <div className="grid gap-3 rounded-md border border-line p-3 sm:grid-cols-2">
            <div className="sm:col-span-2">
              <span className="label">Target URL</span>
              <input className="input font-mono text-[13px]" placeholder="https://app.example.com/" value={targetUrl} onChange={(e) => setTargetUrl(e.target.value)} disabled={running} />
            </div>
            <div>
              <span className="label">Where the token goes</span>
              <select className="input" value={placement} onChange={(e) => setPlacement(e.target.value)} disabled={running}>
                <option value="cookie">A cookie</option>
                <option value="header">A header</option>
                <option value="none">Neither (just hit the URL)</option>
              </select>
            </div>
            {placement !== 'none' && (
              <div>
                <span className="label">{placement === 'cookie' ? 'Cookie name' : 'Header name'}</span>
                <input className="input font-mono text-[13px]" placeholder={placement === 'cookie' ? 'jwt' : 'Authorization'} value={placementHeader} onChange={(e) => setPlacementHeader(e.target.value)} disabled={running} />
              </div>
            )}
            {placement === 'header' && (
              <div>
                <span className="label">Value prefix (optional)</span>
                <input className="input font-mono text-[13px]" placeholder="Bearer " value={placementPrefix} onChange={(e) => setPlacementPrefix(e.target.value)} disabled={running} />
              </div>
            )}
            <div>
              <span className="label">“Valid token” text (optional)</span>
              <input className="input" placeholder={'e.g. "Welcome"'} value={canary} onChange={(e) => setCanary(e.target.value)} disabled={running} />
            </div>
            <div className="sm:col-span-2">
              <span className="label">Extra headers (optional, one per line)</span>
              <textarea className="input font-mono text-[13px]" rows={2} placeholder={'Origin: null'} value={extraHeaders} onChange={(e) => setExtraHeaders(e.target.value)} disabled={running} />
            </div>
          </div>
        )}

        {mode === 'crack' && (
          <div className="grid gap-3 rounded-md border border-line p-3 sm:grid-cols-2">
            <div>
              <span className="label">Try this secret (optional)</span>
              <input className="input font-mono text-[13px]" placeholder="leave blank to try a dictionary instead" value={crackPassword} onChange={(e) => setCrackPassword(e.target.value)} disabled={running} />
            </div>
            <FilePicker label="Dictionary file (optional)" hint="Leave empty to use jwt_tool’s own common-secrets list." multiple={false} accept="*"
              files={dictFile ? [dictFile] : []} onChange={(fs) => setDictFile(fs[0] || null)} />
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2">
          <button className="btn-primary" onClick={run} disabled={running || !token.trim()}>{running ? 'Running…' : 'Run jwt_tool'}</button>
          {running && <button className="btn-ghost" onClick={() => api.cancelScan(scan.id)}>Stop</button>}
        </div>
        {error && <p className="text-sm text-crit">{error}</p>}
      </div>

      {!scan ? <Empty mood="sleep" title="No results yet">Paste a token above and run jwt_tool.</Empty> : (
        <div className="space-y-4">
          <div className="flex items-center gap-4"><StateBadge state={scan.state} />{r?.mode_label && <span className="text-xs text-faint">{r.mode_label}</span>}</div>
          {scan.error && <Banner kind="error" title="jwt_tool couldn’t finish">{scan.error}</Banner>}
          <Tabs tabs={[{ id: 'result', label: 'Results' }, { id: 'terminal', label: 'Terminal output' }]} value={tab} onChange={setTab} />
          {tab === 'terminal' && <ScanTerminal scanId={scan.id} channels={scan.channels} rows={22} />}
          {tab === 'result' && (
            running ? <Empty mood="wait" title="jwt_tool is running">Switch to Terminal output to watch it live.</Empty>
              : !r ? <Empty title="No result" />
                : <div className="space-y-4">
                  {r.cracked_secret && <Banner kind="warn" title="Weak secret found"><span className="font-mono">{r.cracked_secret}</span> is the signing key.</Banner>}
                  {r.not_cracked && <Banner kind="ok" title="Not cracked">The secret was not found in the dictionary used.</Banner>}
                  {(Object.keys(r.header || {}).length > 0 || Object.keys(r.payload || {}).length > 0) && (
                    <div className="grid gap-4 md:grid-cols-2">
                      <div className="card p-3"><p className="mb-1.5 text-xs font-medium uppercase tracking-wide text-faint">Header</p><KvTable obj={r.header} empty="No header claims parsed." /></div>
                      <div className="card p-3"><p className="mb-1.5 text-xs font-medium uppercase tracking-wide text-faint">Payload</p><KvTable obj={r.payload} empty="No payload claims parsed." /></div>
                    </div>
                  )}
                  {r.highlights?.length > 0 && (
                    <div className="card p-3">
                      <p className="mb-1.5 text-xs font-medium uppercase tracking-wide text-faint">Scan highlights ({r.highlights.length})</p>
                      <div className="max-h-72 overflow-auto font-mono text-xs leading-relaxed text-mute">{r.highlights.map((l, i) => <div key={i}>{l}</div>)}</div>
                    </div>
                  )}
                </div>
          )}
        </div>
      )}
    </>
  )
}

// ------------------------------------------------------------------------------ sqlmap
export function SqlmapPage() {
  const { id } = useParams()
  const project = useProject(id)
  const { scan, setScan, tab, setTab, running } = useLatestScan(id, 'sqlmap')
  const [mode, setMode] = useState('request')
  const [rawRequest, setRawRequest] = useState('')
  const [https, setHttps] = useState(false)
  const [url, setUrl] = useState('')
  const [data, setData] = useState('')
  const [headers, setHeaders] = useState('')
  const [error, setError] = useState('')

  async function run() {
    setError('')
    try {
      const body = mode === 'request' ? { mode, raw_request: rawRequest, https }
        : { mode, url, data, extra_headers: headers.split('\n').filter((l) => l.trim()) }
      const s = await api.extra.sqlmap(id, body); setScan(s); setTab('terminal')
    } catch (e) { setError(e.message) }
  }

  const r = scan?.result_json
  const ready = mode === 'request' ? rawRequest.trim().length > 0 : url.trim().length > 0

  return (
    <>
      <Crumb id={id} project={project} label="sqlmap" />
      <PageTitle title="sqlmap" sub="Automatic SQL injection testing. Pasting a full HTTP request (from Burp or your browser’s dev tools) is the most reliable way, since headers, cookies and the body all come along exactly as captured. Full options are in Settings → sqlmap." />
      <div className="card mb-6 space-y-3 p-4">
        <div className="seg">
          <button className={`seg-btn ${mode === 'request' ? 'seg-on' : ''}`} onClick={() => setMode('request')} disabled={running}>Paste a request</button>
          <button className={`seg-btn ${mode === 'url' ? 'seg-on' : ''}`} onClick={() => setMode('url')} disabled={running}>Just a URL</button>
        </div>
        {mode === 'request' ? (
          <div>
            <span className="label">HTTP request</span>
            <textarea className="input font-mono text-[13px]" rows={10} spellCheck={false}
              placeholder={'GET /item?id=1 HTTP/1.1\nHost: target.example.com\nCookie: session=...\n\n'}
              value={rawRequest} onChange={(e) => setRawRequest(e.target.value)} disabled={running} />
            <div className="mt-2 flex flex-wrap items-center gap-4">
              <label className="flex items-center gap-2 text-sm text-ink"><input type="checkbox" className="accent-[#37B6A6]" checked={https} onChange={(e) => setHttps(e.target.checked)} disabled={running} />Treat as HTTPS</label>
              <span className="text-xs text-faint">Tip: mark the injection point with an asterisk, e.g. <span className="font-mono">id=1*</span>, if sqlmap should test a specific spot.</span>
            </div>
          </div>
        ) : (
          <div className="space-y-3">
            <div><span className="label">URL</span><input className="input font-mono text-[13px]" placeholder="https://target.example.com/item?id=1" value={url} onChange={(e) => setUrl(e.target.value)} disabled={running} /></div>
            <div><span className="label">POST data (optional)</span><input className="input font-mono text-[13px]" placeholder="id=1&name=test" value={data} onChange={(e) => setData(e.target.value)} disabled={running} /></div>
            <div><span className="label">Extra headers (optional, one per line)</span><textarea className="input font-mono text-[13px]" rows={2} value={headers} onChange={(e) => setHeaders(e.target.value)} disabled={running} /></div>
          </div>
        )}
        <div className="flex flex-wrap items-center gap-2">
          <button className="btn-primary" onClick={run} disabled={running || !ready}>{running ? 'Running…' : 'Run sqlmap'}</button>
          {running && <button className="btn-ghost" onClick={() => api.cancelScan(scan.id)}>Stop</button>}
        </div>
        {error && <p className="text-sm text-crit">{error}</p>}
      </div>

      {!scan ? <Empty mood="sleep" title="No results yet">Paste a request (or a URL) above and run sqlmap.</Empty> : (
        <div className="space-y-4">
          <StateBadge state={scan.state} />
          {scan.error && <Banner kind="error" title="sqlmap couldn’t finish">{scan.error}</Banner>}
          <Tabs tabs={[{ id: 'result', label: 'Results' }, { id: 'terminal', label: 'Terminal output' }]} value={tab} onChange={setTab} />
          {tab === 'terminal' && <ScanTerminal scanId={scan.id} channels={scan.channels} rows={24} />}
          {tab === 'result' && (
            running ? <Empty mood="wait" title="sqlmap is running">This can take a while depending on the settings. Switch to Terminal output to watch it live.</Empty>
              : !r ? <Empty title="No result" />
                : r.injectable ? (
                  <div className="space-y-3">
                    <Banner kind="error" title={`Injectable${r.dbms ? ` — back-end DBMS: ${r.dbms}` : ''}`}>{r.findings.length} parameter{r.findings.length === 1 ? '' : 's'} confirmed vulnerable.</Banner>
                    <div className="card divide-y divide-line">
                      {r.findings.map((f, i) => (
                        <div key={i} className="p-3"><p className="text-sm text-ink">{f.param}</p><p className="mt-0.5 text-xs text-mute">{f.evidence}</p></div>
                      ))}
                    </div>
                  </div>
                ) : <Banner kind="ok" title="Not injectable">sqlmap did not find a SQL injection on this request with the current settings.</Banner>
          )}
        </div>
      )}
    </>
  )
}
