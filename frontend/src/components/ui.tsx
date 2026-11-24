import type React from 'react'
// Re-export the existing design-system primitives so pages import from one place.
export {
  PageFrame, DataPanel, MetricTile, ActionButton, Badge, AlertBox, EmptyState, toneForStatus,
} from './EnterpriseDesign'
import { Badge, EmptyState, toneForStatus } from './EnterpriseDesign'
import type { Tone } from './EnterpriseDesign'

export function cx(...parts: Array<string | false | null | undefined>) {
  return parts.filter(Boolean).join(' ')
}

// ── Status badge with human labels for JobStatus and friends ──────────────────
const STATUS_LABELS: Record<string, string> = {
  success: 'Completed',
  partial_success: 'Partial success',
  auth_failed: 'Auth failed',
  timed_out: 'Timed out',
  never_logged_in: 'Never logged in',
}

export function StatusBadge({ value }: { value: string | null | undefined }) {
  if (!value) return <span className="text-slate-400">—</span>
  const raw = STATUS_LABELS[value] ?? value.replace(/_/g, ' ')
  const label = raw.charAt(0).toUpperCase() + raw.slice(1)
  return <Badge tone={toneForStatus(value)}>{label}</Badge>
}

// ── Loading / error / empty / unavailable states ──────────────────────────────
export function Spinner({ label }: { label?: string }) {
  return (
    <div className="flex items-center gap-2 text-sm text-slate-500">
      <span className="h-4 w-4 animate-spin rounded-full border-2 border-slate-200 border-t-slate-600" />
      {label ?? 'Loading…'}
    </div>
  )
}

export function LoadingPanel({ label }: { label?: string }) {
  return (
    <div className="rounded-xl border border-slate-200 bg-white p-6">
      <div className="space-y-3">
        <div className="h-4 w-1/3 animate-pulse rounded bg-slate-100" />
        <div className="h-3 w-2/3 animate-pulse rounded bg-slate-100" />
        <div className="h-3 w-1/2 animate-pulse rounded bg-slate-100" />
      </div>
      <div className="mt-4"><Spinner label={label} /></div>
    </div>
  )
}

export function ErrorState({ title = 'Backend support not available', detail, onRetry }: { title?: string; detail?: string; onRetry?: () => void }) {
  return (
    <div className="rounded-xl border border-red-100 bg-red-50 p-6 text-center">
      <div className="text-sm font-medium text-red-800">{title}</div>
      {detail ? <div className="mt-1 text-sm text-red-700">{detail}</div> : null}
      {onRetry ? (
        <button onClick={onRetry} className="mt-4 h-9 rounded-lg border border-red-200 bg-white px-3.5 text-sm font-medium text-red-700 transition-colors hover:bg-red-100">Retry</button>
      ) : null}
    </div>
  )
}

export function UnavailableState({ title, detail }: { title: string; detail?: string }) {
  return (
    <div className="rounded-xl border border-dashed border-slate-300 bg-slate-50 px-6 py-10 text-center">
      <div className="text-sm font-medium text-slate-800">{title}</div>
      <div className="mt-1 text-sm text-slate-500">{detail ?? 'Backend support required for this module.'}</div>
    </div>
  )
}

// Resolve an RTK Query error into a readable message.
export function apiErrorMessage(error: unknown): string {
  if (!error) return 'Unknown error'
  const e = error as { status?: number | string; data?: { detail?: unknown; message?: unknown }; error?: string }
  const detail = e.data?.detail ?? e.data?.message
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) return detail.map((d) => (typeof d === 'string' ? d : JSON.stringify(d))).join(', ')
  if (e.error) return e.error
  if (e.status) return `Request failed (${e.status})`
  return 'Request failed'
}

// ── Typed data table ──────────────────────────────────────────────────────────
export type Column<T> = {
  key: string
  header: string
  render?: (row: T) => React.ReactNode
  className?: string
}

export function DataTable<T>({
  columns, rows, getRowKey, onRowClick, empty = 'No records found.', minWidth = 760,
}: {
  columns: Column<T>[]
  rows: T[]
  getRowKey: (row: T) => string
  onRowClick?: (row: T) => void
  empty?: string
  minWidth?: number
}) {
  if (rows.length === 0) return <EmptyState title={empty} detail="Adjust filters or run a discovery scan to populate this view." />
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left" style={{ minWidth }}>
        <thead className="text-xs text-slate-500">
          <tr>{columns.map((c) => <th key={c.key} className={cx('border-b border-slate-200 px-4 py-2.5 font-medium', c.className)}>{c.header}</th>)}</tr>
        </thead>
        <tbody className="divide-y divide-slate-100">
          {rows.map((row) => (
            <tr
              key={getRowKey(row)}
              onClick={onRowClick ? () => onRowClick(row) : undefined}
              className={cx('bg-white text-sm', onRowClick && 'cursor-pointer transition-colors hover:bg-slate-50')}
            >
              {columns.map((c) => (
                <td key={c.key} className={cx('px-4 py-2.5 align-middle text-slate-700', c.className)}>
                  {c.render ? c.render(row) : '—'}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

// ── Wizard stepper ────────────────────────────────────────────────────────────
export function Stepper({ steps, current }: { steps: string[]; current: number }) {
  return (
    <ol className="flex flex-wrap items-center gap-x-6 gap-y-2">
      {steps.map((label, i) => {
        const state = i < current ? 'done' : i === current ? 'active' : 'todo'
        return (
          <li key={label} className={cx(
            'flex items-center gap-2 text-sm',
            state === 'active' && 'font-medium text-slate-950',
            state === 'done' && 'text-slate-600',
            state === 'todo' && 'text-slate-400',
          )}>
            <span className={cx(
              'flex h-5 w-5 items-center justify-center rounded-full font-mono text-[11px]',
              state === 'active' && 'bg-blue-700 text-white',
              state === 'done' && 'bg-slate-200 text-slate-700',
              state === 'todo' && 'border border-slate-300 text-slate-500',
            )}>
              {state === 'done' ? (
                <svg aria-hidden="true" viewBox="0 0 16 16" className="h-3 w-3" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round"><path d="M3.5 8.5l3 3 6-7" /></svg>
              ) : i + 1}
            </span>
            {label}
          </li>
        )
      })}
    </ol>
  )
}

// ── Form controls ─────────────────────────────────────────────────────────────
const control = 'w-full rounded-lg border border-slate-300 bg-white text-sm text-slate-950 outline-none transition-[border-color,box-shadow] placeholder:text-slate-400 focus:border-blue-700 focus:ring-[3px] focus:ring-blue-700/15'

export function Field({ label, hint, error, required, children }: { label: string; hint?: string; error?: string; required?: boolean; children: React.ReactNode }) {
  return (
    <label className="block">
      <span className="text-sm font-medium text-slate-900">{label}{required ? <span className="text-red-600"> *</span> : null}</span>
      {hint ? <span className="mt-0.5 block text-xs text-slate-500">{hint}</span> : null}
      <div className="mt-2">{children}</div>
      {error ? <span className="mt-1 block text-xs text-red-600">{error}</span> : null}
    </label>
  )
}

export function TextInput(props: React.InputHTMLAttributes<HTMLInputElement>) {
  return <input {...props} className={cx('h-9 px-3', control, props.className)} />
}

export function TextArea(props: React.TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <textarea {...props} className={cx('px-3 py-2', control, props.className)} />
}

export type Option = { value: string; label: string; hint?: string; disabled?: boolean }

export function RadioCards({ value, options, onChange, columns = 2 }: { value: string | null; options: Option[]; onChange: (v: string) => void; columns?: number }) {
  return (
    <div className={cx('grid gap-2', columns === 3 ? 'sm:grid-cols-3' : columns === 1 ? 'grid-cols-1' : 'sm:grid-cols-2')}>
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          disabled={o.disabled}
          onClick={() => onChange(o.value)}
          className={cx(
            'rounded-lg border p-3 text-left transition-colors disabled:cursor-not-allowed disabled:opacity-50',
            value === o.value ? 'border-blue-700 bg-white shadow-[inset_0_0_0_1px_var(--accent)]' : 'border-slate-200 bg-white hover:border-slate-300 hover:bg-slate-50',
          )}
        >
          <div className="text-sm font-medium text-slate-950">{o.label}</div>
          {o.hint ? <div className="mt-0.5 text-xs text-slate-500">{o.hint}</div> : null}
        </button>
      ))}
    </div>
  )
}

export function CheckChips({ values, options, onToggle }: { values: string[]; options: Option[]; onToggle: (v: string) => void }) {
  return (
    <div className="flex flex-wrap gap-2">
      {options.map((o) => {
        const active = values.includes(o.value)
        return (
          <button
            key={o.value}
            type="button"
            disabled={o.disabled}
            onClick={() => onToggle(o.value)}
            className={cx(
              'h-8 rounded-lg border px-3 text-sm transition-colors disabled:opacity-50',
              active ? 'border-slate-900 bg-slate-900 text-white' : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-100',
            )}
          >
            {o.label}
          </button>
        )
      })}
    </div>
  )
}

export function NativeSelect({ value, options, onChange, placeholder }: { value: string; options: Option[]; onChange: (v: string) => void; placeholder?: string }) {
  return (
    <select
      value={value}
      onChange={(e) => onChange(e.target.value)}
      className={cx('h-9 px-2', control)}
    >
      {placeholder ? <option value="">{placeholder}</option> : null}
      {options.map((o) => <option key={o.value} value={o.value} disabled={o.disabled}>{o.label}</option>)}
    </select>
  )
}

export function InlineAlert({ tone = 'amber', children }: { tone?: Tone; children: React.ReactNode }) {
  const tones: Record<string, string> = {
    amber: 'border-amber-200 bg-amber-50 text-amber-900',
    red: 'border-red-200 bg-red-50 text-red-800',
    blue: 'border-blue-100 bg-blue-50 text-blue-900',
    green: 'border-emerald-200 bg-emerald-50 text-emerald-900',
    slate: 'border-slate-200 bg-slate-50 text-slate-700',
    purple: 'border-slate-200 bg-slate-50 text-slate-700',
  }
  return <div className={cx('rounded-lg border px-3 py-2 text-sm', tones[tone])}>{children}</div>
}
