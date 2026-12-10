import { useState } from 'react'
import { api } from '../api'
import { Icon } from './Icon'
import { Banner, Modal, Switch, formatBytes } from './ui'

const DEFAULT_LINES = 500
const DEFAULT_MB = 50

function startDownload(url) {
  const a = document.createElement('a')
  a.href = url
  a.download = ''
  document.body.appendChild(a)
  a.click()
  a.remove()
}

/** Builds one plain-text PDF with the results of every tool that has run on the project. */
export default function ReportDialog({ project, onClose }) {
  const [everyLine, setEveryLine] = useState(false)
  const [lines, setLines] = useState(String(DEFAULT_LINES))
  const [mb, setMb] = useState(String(DEFAULT_MB))
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const [res, setRes] = useState(null)

  const linesNum = Number(lines)
  const mbNum = Number(mb)
  const linesOk = everyLine || (Number.isInteger(linesNum) && linesNum >= 1 && linesNum <= 1000000)
  const mbOk = Number.isFinite(mbNum) && mbNum >= 1 && mbNum <= 500
  const ready = linesOk && mbOk && !busy

  async function build() {
    setBusy(true); setErr(''); setRes(null)
    try {
      const out = await api.buildReport(project.id, { max_lines: everyLine ? 0 : linesNum, max_size_mb: mbNum })
      setRes(out)
      if (out.parts.length === 1) startDownload(out.parts[0].url)   // one file: just download it
    } catch (e) { setErr(e.message) }
    setBusy(false)
  }

  const groups = res ? Object.entries(res.sections.reduce((m, s) => { m[s.group] = (m[s.group] || 0) + 1; return m }, {})) : []
  return (
    <Modal title="Project report" onClose={busy ? () => {} : onClose} width="34rem">
      <div className="flex items-start gap-3.5">
        <span className="grid h-10 w-10 flex-none place-items-center rounded-xl bg-brand/15 text-brand"><Icon name="file" size={20} /></span>
        <div className="min-w-0">
          <h2 className="text-lg font-semibold tracking-tight text-ink">Project report (PDF)</h2>
          <p className="mt-1 text-sm leading-relaxed text-mute">
            One plain-text PDF of “{project.name}” with a heading for every scan that has run (Nmap, subdomains, nameservers, host up/down and the Web App PT tools) and its output underneath.
            It is built from whatever has been run at this moment. Your results folders are only read, never changed.
          </p>
        </div>
      </div>

      {!res && (
        <div className="mt-5 space-y-4">
          <div className="rounded-xl border border-line bg-[var(--c-field)] p-3.5">
            <div className="flex items-start justify-between gap-4">
              <div className="min-w-0">
                <p className="text-sm text-ink">Include every line of every output</p>
                <p className="mt-0.5 text-xs text-faint">Off by default: very long outputs, such as a full-port scan or a big directory list, are cut and the PDF says how many lines were left out.</p>
              </div>
              <Switch checked={everyLine} onChange={setEveryLine} label="Include every line of every output" />
            </div>
            {!everyLine && (
              <div className="mt-3">
                <label className="label" htmlFor="rep-lines">Lines kept per file</label>
                <input id="rep-lines" className="input !w-40 font-mono text-[13px]" inputMode="numeric" value={lines}
                  onChange={(e) => setLines(e.target.value.replace(/[^\d]/g, ''))} />
                {!linesOk && <p className="mt-1 text-xs text-crit">Enter a number from 1 to 1,000,000, or switch on “every line”.</p>}
              </div>)}
          </div>
          <div>
            <label className="label" htmlFor="rep-mb">Largest PDF to make (MB)</label>
            <input id="rep-mb" className="input !w-40 font-mono text-[13px]" inputMode="decimal" value={mb}
              onChange={(e) => setMb(e.target.value.replace(/[^\d.]/g, ''))} />
            <p className="mt-1 text-xs text-faint">{mbOk ? 'If the report would be bigger than this, it is split into several PDFs (plus one zip of them all) so each is small enough to upload.' : <span className="text-crit">Enter a number from 1 to 500.</span>}</p>
          </div>
        </div>)}

      {err && <div className="mt-4"><Banner kind="error">{err}</Banner></div>}

      {res && (
        <div className="mt-5 space-y-4">
          <Banner kind="ok" title={res.parts.length === 1 ? 'Your report is ready' : `Your report is ready in ${res.parts.length} parts`}>
            {res.parts.length === 1 ? 'The download should have started. If it did not, use the button below.' : 'Download each part, or the zip with all of them.'}
            {' '}A copy is kept in the “{res.folder}” folder of this project’s results folder.
          </Banner>
          {res.scans_running > 0 && <Banner kind="warn" title="Scans are still running">{res.scans_running} scan{res.scans_running === 1 ? ' is' : 's are'} still running in this project, so their output so far is included. Build the report again once {res.scans_running === 1 ? 'it has' : 'they have'} finished.</Banner>}
          <ul className="divide-y divide-line overflow-hidden rounded-xl border border-line">
            {res.parts.map((p) => (
              <li key={p.name} className="flex items-center gap-3 px-3.5 py-2.5">
                <div className="min-w-0 flex-1">
                  <p className="truncate font-mono text-[13px] text-ink">{p.name}</p>
                  <p className="text-xs text-faint">{p.pages} page{p.pages === 1 ? '' : 's'} · {formatBytes(p.size_bytes)} · {p.runs.length} run{p.runs.length === 1 ? '' : 's'}</p>
                </div>
                <a className="btn-sub inline-flex items-center gap-1.5" href={p.url} download><Icon name="download" size={14} />Download</a>
              </li>))}
            {res.zip_url && (
              <li className="flex items-center gap-3 bg-raised px-3.5 py-2.5">
                <div className="min-w-0 flex-1"><p className="truncate font-mono text-[13px] text-ink">{res.zip}</p><p className="text-xs text-faint">All parts in one zip</p></div>
                <a className="btn-sub inline-flex items-center gap-1.5" href={res.zip_url} download><Icon name="download" size={14} />Download zip</a>
              </li>)}
          </ul>
          <p className="text-xs leading-relaxed text-mute">
            Included: {groups.map(([g, n]) => `${g} (${n} run${n === 1 ? '' : 's'})`).join(', ')}.
          </p>
          {res.truncated.length > 0 && (
            <div className="rounded-xl border border-med/40 bg-med/10 px-3.5 py-2.5 text-xs text-mute">
              <p className="font-medium text-ink">{res.truncated.length} long output{res.truncated.length === 1 ? ' was' : 's were'} shortened to {res.limit_lines.toLocaleString()} lines</p>
              <ul className="mt-1 space-y-0.5">{res.truncated.slice(0, 6).map((t) => <li key={t.file} className="break-all font-mono text-[11.5px]">{t.file} ({t.total_lines.toLocaleString()} lines)</li>)}
                {res.truncated.length > 6 && <li>and {res.truncated.length - 6} more</li>}</ul>
              <p className="mt-1.5">Want them complete? Build again with “Include every line” switched on. The full outputs are always in the results folder as well.</p>
            </div>)}
          {res.warnings.length > 0 && <Banner kind="warn" title="Please note">{res.warnings.slice(0, 5).join(' ')}</Banner>}
        </div>)}

      <div className="mt-6 flex flex-wrap items-center justify-end gap-2.5">
        {res
          ? <><button className="btn-ghost" onClick={() => setRes(null)}>Build another</button><button className="btn-primary" onClick={onClose}>Done</button></>
          : <><button className="btn-ghost" onClick={onClose} disabled={busy}>Cancel</button>
            <button className="btn-primary inline-flex items-center gap-2" onClick={build} disabled={!ready}>
              <Icon name="download" size={16} />{busy ? 'Building the PDF…' : 'Build the PDF'}</button></>}
      </div>
      {busy && <p className="mt-3 text-right text-xs text-faint">Big projects can take a minute. Keep this window open.</p>}
    </Modal>
  )
}
