import type { FormEvent } from 'react'

import type { Platform } from '../../api/types'
import {
  ActionButton,
  Field,
  TextInput,
} from '../../components/ui'
import {
  interpretExpectedAccountExpiry,
  type ExpectedAccountForm,
  type ExpectedAccountFormErrors,
  type ExpectedAccountsState,
  type SupportedExpectedAccountScope,
} from './expectedAccountsModel'

const SCOPE_OPTIONS = [
  { value: 'global', label: 'All assets' },
  { value: 'platform', label: 'One platform' },
  { value: 'asset', label: 'One asset' },
  { value: 'tag', label: 'Assets with a tag' },
]

const PLATFORMS: Platform[] = [
  'rhel', 'centos', 'ubuntu', 'sles', 'solaris', 'aix', 'hpux', 'windows',
  'mysql', 'mssql', 'mongodb', 'oracle_db', 'postgresql', 'redis',
]
const PLATFORM_OPTIONS = PLATFORMS.map((platform) => ({ value: platform, label: platform }))

type Props = {
  state: ExpectedAccountsState
  busy: boolean
  creating: boolean
  onFieldChange: (field: keyof ExpectedAccountForm, value: string) => void
  onScopeChange: (scope: SupportedExpectedAccountScope) => void
  onSubmit: () => void
}

export default function ExpectedAccountRuleForm({
  state,
  busy,
  creating,
  onFieldChange,
  onScopeChange,
  onSubmit,
}: Props) {
  const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'browser local timezone'
  const expiry = interpretExpectedAccountExpiry(state.form.expiresAt)
  const errorEntries = Object.entries(state.errors).filter((entry) => Boolean(entry[1]))
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    onSubmit()
  }

  return (
    <form onSubmit={submit} noValidate>
      <fieldset disabled={busy} className="border-0 p-0">
        {errorEntries.length > 0 ? (
          <div role="alert" className="mx-4 mt-4 rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-800">
            <p className="font-semibold">Correct the highlighted fields before creating this rule.</p>
            <ul className="mt-1 list-disc pl-5">
              {errorEntries.map(([field, message]) => <li key={field}>{message}</li>)}
            </ul>
          </div>
        ) : null}
        <div className="grid gap-4 px-4 py-4 md:grid-cols-2 lg:grid-cols-3">
          <Field label="Rule name" required>
            <TextInput
              id="expected-rule-name"
              value={state.form.name}
              onChange={(event) => onFieldChange('name', event.target.value)}
              placeholder="Backup service accounts"
              required
              aria-required="true"
              {...errorAttributes('name', state.errors.name)}
            />
            <FieldError field="name" errors={state.errors} />
          </Field>
          <Field label="Account name glob" required hint="For example, svc_*">
            <TextInput
              id="expected-account-glob"
              value={state.form.glob}
              onChange={(event) => onFieldChange('glob', event.target.value)}
              placeholder="svc_*"
              required
              aria-required="true"
              {...errorAttributes('glob', state.errors.glob)}
            />
            <FieldError field="glob" errors={state.errors} />
          </Field>
          <Field label="Scope" required>
            <AccessibleSelect
              id="expected-scope"
              value={state.form.scope}
              options={SCOPE_OPTIONS}
              onChange={(value) => onScopeChange(value as SupportedExpectedAccountScope)}
              required
            />
          </Field>
          <ScopeTargetFields state={state} onFieldChange={onFieldChange} />
          <Field label="Approved by" required hint="Named approver, recorded permanently">
            <TextInput
              id="expected-approved-by"
              value={state.form.approvedBy}
              onChange={(event) => onFieldChange('approvedBy', event.target.value)}
              placeholder="ciso@example.com"
              required
              aria-required="true"
              {...errorAttributes('approvedBy', state.errors.approvedBy)}
            />
            <FieldError field="approvedBy" errors={state.errors} />
          </Field>
          <Field label="Expires" hint={`Interpreted in ${timezone}; leave blank for no expiry`}>
            <TextInput
              id="expected-expires-at"
              type="datetime-local"
              value={state.form.expiresAt}
              onChange={(event) => onFieldChange('expiresAt', event.target.value)}
              {...errorAttributes('expiresAt', state.errors.expiresAt)}
            />
            <FieldError field="expiresAt" errors={state.errors} />
            {state.form.expiresAt && expiry.iso ? (
              <span className="mt-1 block text-xs text-slate-600">
                Interpreted UTC instant: {expiry.iso}
              </span>
            ) : null}
          </Field>
          <div className="flex items-end">
            <ActionButton variant="primary" type="submit" disabled={busy}>
              {creating ? 'Creating rule…' : 'Create rule'}
            </ActionButton>
          </div>
        </div>
      </fieldset>
    </form>
  )
}

function ScopeTargetFields({
  state,
  onFieldChange,
}: {
  state: ExpectedAccountsState
  onFieldChange: (field: keyof ExpectedAccountForm, value: string) => void
}) {
  if (state.form.scope === 'platform') {
    return (
      <Field label="Platform" required>
        <AccessibleSelect
          id="expected-platform"
          value={state.form.platform}
          placeholder="Choose a platform"
          options={PLATFORM_OPTIONS}
          onChange={(value) => onFieldChange('platform', value)}
          error={state.errors.platform}
          required
        />
        <FieldError field="platform" errors={state.errors} />
      </Field>
    )
  }
  if (state.form.scope === 'asset') {
    return (
      <Field label="Asset UUID" required>
        <TextInput
          id="expected-asset-id"
          value={state.form.assetId}
          onChange={(event) => onFieldChange('assetId', event.target.value)}
          placeholder="123e4567-e89b-12d3-a456-426614174000"
          required
          aria-required="true"
          {...errorAttributes('assetId', state.errors.assetId)}
        />
        <FieldError field="assetId" errors={state.errors} />
      </Field>
    )
  }
  if (state.form.scope === 'tag') {
    return (
      <>
        <Field label="Tag key" required>
          <TextInput
            id="expected-tag-key"
            value={state.form.tagKey}
            onChange={(event) => onFieldChange('tagKey', event.target.value)}
            placeholder="environment"
            required
            aria-required="true"
            {...errorAttributes('tagKey', state.errors.tagKey)}
          />
          <FieldError field="tagKey" errors={state.errors} />
        </Field>
        <Field label="Tag value" required>
          <TextInput
            id="expected-tag-value"
            value={state.form.tagValue}
            onChange={(event) => onFieldChange('tagValue', event.target.value)}
            placeholder="production"
            required
            aria-required="true"
            {...errorAttributes('tagValue', state.errors.tagValue)}
          />
          <FieldError field="tagValue" errors={state.errors} />
        </Field>
      </>
    )
  }
  return null
}

function AccessibleSelect({
  id,
  value,
  options,
  onChange,
  placeholder,
  error,
  required,
}: {
  id: string
  value: string
  options: Array<{ value: string; label: string }>
  onChange: (value: string) => void
  placeholder?: string
  error?: string
  required?: boolean
}) {
  return (
    <select
      id={id}
      value={value}
      onChange={(event) => onChange(event.target.value)}
      required={required}
      aria-required={required ? 'true' : undefined}
      className="h-9 w-full rounded-md border border-slate-300 bg-white px-2 text-sm outline-none focus:border-blue-500 focus:ring-2 focus:ring-blue-100"
      {...errorAttributes(id.replace(/^expected-/, ''), error)}
    >
      {placeholder ? <option value="">{placeholder}</option> : null}
      {options.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
    </select>
  )
}

function errorAttributes(field: string, error?: string) {
  return error ? { 'aria-invalid': true as const, 'aria-describedby': `${field}-error` } : {}
}

function FieldError({ field, errors }: { field: keyof ExpectedAccountForm; errors: ExpectedAccountFormErrors }) {
  const error = errors[field]
  return error ? <span id={`${field}-error`} className="mt-1 block text-xs font-medium text-red-600">{error}</span> : null
}
