# Authentication Activity and New-Environment Detection

## Goal

Give each user a 90-day view of successful application sign-ins and flag a sign-in environment that has not previously been seen for that user, without identifying or fingerprinting the physical device that stores a passkey.

## Scope

This change records successful password and passkey sign-ins in a dedicated authentication activity record. It does not add authenticator attestation, passkey transport metadata, physical-device tracking, email notifications, or browser fingerprinting.

## Data model

`authentication_policy` gains `activity_retention_days`, defaulting to 90 and constrained to 1 through 365. Administrators with `settings:manage` can read and update the value on the existing Authentication settings page.

`authentication_activities` holds the user ID, authentication method (`password` or `passkey`), optional passkey ID, a user-agent-derived browser/operating-system display label, a server-derived HMAC environment identifier, a new-environment flag, and the occurred-at timestamp. It stores neither a raw IP address nor the full user-agent string. A passkey deletion preserves its activity history by setting the optional passkey reference to null.

The environment identifier is an HMAC, keyed by the application secret, over the user ID, normalized user agent, and the client network prefix. IPv4 uses a /24 prefix and IPv6 a /56 prefix. It is only used for equality checks and is never returned by the API.

## Authentication flow

After a successful password or passkey authentication, the backend derives the browser/OS label and environment identifier. The event is marked `new_environment` only if there is already a prior activity event for the user and no retained activity event has the same identifier. The first retained event establishes a baseline and is not flagged, per the requested “skip first” behavior.

The successful-login audit events remain unchanged. Activity events are a user-facing, privacy-minimized security view rather than a replacement for the privileged audit trail.

## Retention

A daily Celery Beat task removes activity rows older than each current policy retention period. The authenticated activity-list endpoint also filters out expired rows so users never see data beyond the configured limit between task runs. Changing the retention value applies to existing activities at the next cleanup run.

## API and UI

`GET /auth/activity` returns only the authenticated user’s retained events, newest first, with pagination. It exposes time, method, passkey name when the passkey still exists, browser/OS label, and `new_environment`; it does not expose raw IP data, full user agents, or the HMAC identifier.

The existing `GET` and `PUT /settings/authentication` responses include `activity_retention_days` and validate updates between 1 and 365.

The My Passkeys page gains a Recent sign-in activity panel. New environments carry a visible marker explaining that the signal means a changed browser/network environment, not a confirmed new physical device. The Authentication settings page provides an accessible numeric retention control with a 90-day default.

## Error handling and access control

Activity is recorded only after authentication verification succeeds. A telemetry failure rolls back the login transaction and returns the server error rather than issuing credentials without recording a successful sign-in. Users can access only their own activity; administrators configure retention but cannot use this endpoint to inspect another user’s activity.

## Testing

Backend tests cover first-event suppression, recognition of a matching environment, detection of a changed environment, retention filtering and cleanup, user isolation, policy validation, and activity creation on both password and passkey login. Frontend build verification confirms the updated settings and security page compile.
