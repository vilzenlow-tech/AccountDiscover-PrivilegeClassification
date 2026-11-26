import { useMemo, useState } from 'react'
import type React from 'react'
import { Link, NavLink, useLocation } from 'react-router-dom'

export type NavGroup = { label: string; items: Array<{ to: string; label: string }> }
export type DataRow = Record<string, string | number | boolean | null | undefined>
export type Tone = 'slate' | 'blue' | 'green' | 'amber' | 'red' | 'purple'

// Status color lives in a small dot; the badge itself stays neutral.
const toneDot: Record<Tone, string | null> = {
  slate: null,
  purple: null,
  blue: 'bg-blue-700',
  green: 'bg-emerald-600',
  amber: 'bg-amber-500',
  red: 'bg-red-600',
}

const alertTone: Record<Tone, string> = {
  slate: 'bg-slate-50 text-slate-800 ring-slate-200',
  purple: 'bg-slate-50 text-slate-800 ring-slate-200',
  blue: 'bg-blue-50 text-blue-900 ring-blue-100',
  green: 'bg-emerald-50 text-emerald-900 ring-emerald-100',
  amber: 'bg-amber-50 text-amber-900 ring-amber-100',
  red: 'bg-red-50 text-red-800 ring-red-100',
}

function asTone(tone: Tone | string): Tone {
  return tone in toneDot ? tone as Tone : 'slate'
}

export function EnterpriseShell({
  navGroups,
  userEmail,
  children,
  onLogout,
}: {
  navGroups: NavGroup[]
  userEmail?: string
  children: React.ReactNode
  onLogout: () => void
}) {
  const location = useLocation()
  const current = navGroups.flatMap((group) => group.items).find((item) => item.to === location.pathname)

  return (
    <div className="min-h-screen bg-[var(--page)] text-slate-950">
      <div className="grid min-h-screen grid-cols-1 lg:grid-cols-[256px_minmax(0,1fr)]">
        <aside className="hidden bg-slate-950 text-slate-300 lg:flex lg:flex-col">
          <div className="px-5 py-5 text-[15px] font-medium text-white">Account Discovery</div>
          <nav className="flex-1 overflow-y-auto px-3 pb-4">
            {navGroups.map((group) => (
              <div key={group.label} className="mt-6 first:mt-2">
                <div className="px-3 pb-2 text-xs text-slate-500">{group.label}</div>
                <div className="space-y-0.5">
                  {group.items.map((item) => (
                    <NavLink
                      key={item.to}
                      to={item.to}
                      end={item.to === '/'}
                      className={({ isActive }) =>
                        `flex h-9 items-center rounded-lg px-3 text-sm transition-colors ${
                          isActive ? 'bg-white/[0.08] text-white' : 'text-slate-400 hover:bg-white/[0.04] hover:text-white'
                        }`
                      }
                    >
                      {item.label}
                    </NavLink>
                  ))}
                </div>
              </div>
            ))}
          </nav>
          <div className="border-t border-white/[0.08] px-5 py-4">
            <div className="truncate text-xs text-slate-300">{userEmail ?? 'Operator'}</div>
            <button className="mt-2 text-xs text-slate-500 transition-colors hover:text-white" onClick={onLogout}>Sign out</button>
          </div>
        </aside>

        <div className="min-w-0">
          <header className="sticky top-0 z-20 border-b border-slate-200 bg-white/95 backdrop-blur">
            <div className="flex h-14 items-center justify-between gap-4 px-4 lg:px-8">
              <div className="text-sm font-medium text-slate-950">{current?.label ?? 'Workspace'}</div>
              <div className="hidden items-center gap-4 md:flex">
                <HealthPill label="API" tone="green" />
                <HealthPill label="MongoDB" tone="green" />
                <HealthPill label="Redis" tone="green" />
              </div>
            </div>
          </header>
          <main className="mx-auto min-w-0 max-w-[1600px] px-4 py-6 lg:px-8">{children}</main>
        </div>
      </div>
    </div>
  )
}

export function PageFrame({
  eyebrow,
  title,
  subtitle,
  actions,
  children,
}: {
  eyebrow: string
  title: string
  subtitle: string
  actions?: React.ReactNode
  children: React.ReactNode
}) {
  return (
    <section className="space-y-6">
      <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-end">
        <div className="min-w-0">
          <div className="text-[13px] text-slate-500">{eyebrow}</div>
          <h1 className="mt-1 text-[1.75rem] font-medium leading-tight text-slate-950">{title}</h1>
          <p className="mt-2 max-w-3xl text-sm leading-6 text-slate-600">{subtitle}</p>
        </div>
        {actions ? <div className="flex flex-wrap gap-2">{actions}</div> : null}
      </div>
      {children}
    </section>
  )
}

export function DataPanel({ title, detail, children }: { title: string; detail?: string; children: React.ReactNode }) {
  return (
    <section className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-[0_1px_2px_rgb(0_0_0/0.04)]">
      <div className="border-b border-slate-200 px-4 py-3">
        <h2 className="text-sm font-medium text-slate-950">{title}</h2>
        {detail ? <p className="mt-0.5 text-[13px] text-slate-500">{detail}</p> : null}
      </div>
      {children}
    </section>
  )
}

export function MetricTile({ label, value, detail, tone = 'slate', to, drillLabel }: { label: string; value: string | number; detail: string; tone?: Tone; to?: string; drillLabel?: string }) {
  // Severity shows as a dot before the label; the figure itself stays neutral.
  const dot = tone === 'red' || tone === 'amber' ? toneDot[tone] : null
  const tileClass = 'rounded-xl border border-slate-200 bg-white p-4 shadow-[0_1px_2px_rgb(0_0_0/0.04)]'
  const body = (
    <>
      <div className="flex items-center gap-2 text-[13px] text-slate-600">
        {dot ? <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${dot}`} /> : null}
        <span className="truncate">{label}</span>
      </div>
      <div className="mt-3 text-[1.75rem] font-medium leading-none tabular-nums text-slate-950">
        {typeof value === 'number' ? value.toLocaleString('en-US') : value}
      </div>
      <div className="mt-3 text-xs leading-4 text-slate-500">{detail}</div>
    </>
  )

  // A metric the reader cannot act on is decoration. When a tile has a filtered
  // view behind it, the whole tile becomes the affordance to reach it.
  if (!to) {
    return <div className={tileClass} data-tone={tone}>{body}</div>
  }
  return (
    <Link
      to={to}
      data-tone={tone}
      aria-label={`${label}: ${value}. ${drillLabel ?? 'View matching records'}`}
      className={`group block ${tileClass} transition-colors hover:border-slate-300`}
    >
      {body}
      <div className="mt-2 text-xs text-slate-600 opacity-0 transition-opacity group-hover:opacity-100 group-focus-visible:opacity-100">
        {drillLabel ?? 'View matching records'} →
      </div>
    </Link>
  )
}

export function StatusBadge({ value }: { value: string }) {
  return <Badge tone={toneForStatus(value)}>{value}</Badge>
}

export function Badge({ tone = 'slate', children }: { tone?: Tone | string; children: React.ReactNode }) {
  const dot = toneDot[asTone(tone)]
  return (
    <span className="inline-flex h-6 items-center gap-1.5 whitespace-nowrap rounded-md bg-slate-100 px-2 text-xs font-medium text-slate-700">
      {dot ? <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${dot}`} /> : null}
      {children}
    </span>
  )
}

export function ActionButton({
  children,
  variant = 'secondary',
  disabled,
  onClick,
  type = 'button',
}: {
  children: React.ReactNode
  variant?: 'primary' | 'secondary' | 'destructive' | 'ghost'
  disabled?: boolean
  onClick?: () => void
  type?: 'button' | 'submit'
}) {
  const classes = {
    primary: 'border-blue-700 bg-blue-700 text-white hover:border-blue-800 hover:bg-blue-800',
    secondary: 'border-slate-300 bg-white text-slate-900 hover:bg-slate-100',
    destructive: 'border-red-600 bg-red-600 text-white hover:border-red-700 hover:bg-red-700',
    ghost: 'border-transparent bg-transparent text-slate-600 hover:bg-slate-100 hover:text-slate-900',
  }[variant]
  return (
    <button
      type={type}
      disabled={disabled}
      onClick={onClick}
      className={`inline-flex h-9 items-center justify-center gap-2 rounded-lg border px-3.5 text-sm font-medium transition-[color,background-color,border-color,transform] active:scale-[0.98] disabled:cursor-not-allowed disabled:opacity-50 ${classes}`}
    >
      {children}
    </button>
  )
}

export function EnterpriseTable({ title, rows, searchable = true, empty = 'No records found.' }: { title: string; rows: DataRow[]; searchable?: boolean; empty?: string }) {
  const [query, setQuery] = useState('')
  const columns = Object.keys(rows[0] ?? {})
  const filteredRows = useMemo(() => {
    const needle = query.trim().toLowerCase()
    if (!needle) return rows
    return rows.filter((row) => columns.some((column) => String(row[column] ?? '').toLowerCase().includes(needle)))
  }, [columns, query, rows])

  return (
    <DataPanel title={title} detail={`${filteredRows.length} of ${rows.length} records`}>
      {searchable ? (
        <div className="border-b border-slate-200 p-3">
          <input
            className="h-9 w-full max-w-sm rounded-lg border border-slate-300 px-3 text-sm outline-none focus:border-blue-700 focus:ring-[3px] focus:ring-blue-700/15"
            placeholder="Search"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
          />
        </div>
      ) : null}
      {filteredRows.length === 0 ? <EmptyState title={rows.length === 0 ? empty : 'No matching records.'} detail="Adjust filters or refresh the source system." /> : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[760px] text-left">
            <thead className="text-xs text-slate-500">
              <tr>{columns.map((column) => <th key={column} className="border-b border-slate-200 px-4 py-2.5 font-medium">{labelize(column)}</th>)}</tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {filteredRows.map((row, index) => (
                <tr key={index} className="bg-white text-sm transition-colors hover:bg-slate-50">
                  {columns.map((column) => <td key={column} className="whitespace-nowrap px-4 py-2.5 text-slate-700">{formatValue(column, row[column])}</td>)}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </DataPanel>
  )
}

export function AlertBox({ message, tone = 'red' }: { message: string; tone?: Tone }) {
  return <div className={`rounded-lg px-4 py-3 text-sm ring-1 ${alertTone[asTone(tone)]}`}>{message}</div>
}

export function EmptyState({ title, detail }: { title: string; detail: string }) {
  return <div className="px-6 py-10 text-center"><div className="text-sm font-medium text-slate-900">{title}</div><div className="mt-1 text-sm text-slate-500">{detail}</div></div>
}

function HealthPill({ label, tone }: { label: string; tone: Tone }) {
  return <span className="inline-flex items-center gap-2 text-xs text-slate-600"><span className={`h-1.5 w-1.5 rounded-full ${tone === 'green' ? 'bg-emerald-600' : 'bg-amber-500'}`} />{label}</span>
}

function formatValue(column: string, value: DataRow[string]) {
  if (typeof value === 'boolean') return <StatusBadge value={value ? 'Enabled' : 'Disabled'} />
  if (value === null || value === undefined || value === '') return <span className="text-slate-400">—</span>
  if (['status', 'result', 'pam', 'discovery'].includes(column)) return <StatusBadge value={String(value)} />
  if (['severity', 'criticality', 'risk', 'privilege'].includes(column)) return <Badge tone={toneForStatus(String(value))}>{String(value)}</Badge>
  return <span>{String(value)}</span>
}

export function toneForStatus(value: string): Tone {
  const normalized = value.toLowerCase()
  if (/domain account/.test(normalized)) return 'purple'
  if (/local account/.test(normalized)) return 'blue'
  if (/database account|database native/.test(normalized)) return 'green'
  if (/(critical|failed|disabled|locked|expired|open|unmanaged|revoked)/.test(normalized)) return 'red'
  if (/(high|pending|queued|scheduled|review|dormant|warning|partial)/.test(normalized)) return 'amber'
  if (/(active|enabled|online|ready|success|completed|managed)/.test(normalized)) return 'green'
  if (/(privileged|scan|running|info)/.test(normalized)) return 'blue'
  return 'slate'
}

function labelize(value: string) {
  return value.replace(/_/g, ' ').replace(/([A-Z])/g, ' $1').replace(/^./, (letter) => letter.toUpperCase())
}
