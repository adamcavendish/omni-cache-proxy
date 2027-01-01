# Console coding standards

Use React, TypeScript and Vite+ in [apps/admin](../apps/admin/).
Follow the [product requirements](../PRODUCT.md) and [visual and interaction
guidelines](../DESIGN.md). Treat the published API and product requirements
as the contract. Report any mismatch with the current client or server.
Edit source files and rebuild the embedded assets.

## API and session state

- Model the [admin API](../docs/ADMIN_API.md) with its documented wire
  names, optional values and status variants. Keep fixtures in tests.
- Use a single same-origin API client. Read live data on startup and after
  sign-out. Omit the authorization header for anonymous requests. Preserve
  empty and error states. Only install a token after successful validation
  and clear it on sign-out. Keep tokens out of URLs, generated commands,
  persistent preferences and error messages.
- Cancel obsolete reads when filters, the selected generation or credentials
  change. Ignore late results after sign-out. Reset the inventory cursor
  when the query changes.
- Use `can_refresh` and `can_gc` to offer actions only in an authorized live
  session. Require server authorization for every write. Show running jobs,
  per-resource failures and incomplete shard results even when HTTP succeeds.

## Components and client setup

- Keep local UI state with its owner. Derive displayed values from the active
  session, selection and locale. Keep language changes independent of route
  selection, entered values and pending requests.
- Use a shared translation catalog for English and
  Simplified Chinese, including errors and accessible names. Preserve command
  syntax, paths, identifiers and protocol terms. Use native controls with
  labels, keyboard focus and a visible selection on compact and wide screens.
  Check light, dark and system appearance while retaining entered values.
- Keep command generation separate from rendering. Use the route's
  advertised endpoint and expose it for copying. Validate each editable field for its
  target syntax before offering copy. Keep the verification command separate
  and preserve the client's signature and integrity checks.
- Distinguish shared inventory from replica-local activity. A version listed
  in an index may have no cached archive. Show partial results explicitly
  when shards are unreadable.

Test model and command generation changes with representative API responses.
For rendering and API changes, [check the release console in a browser](../.agents/verification.md#console-and-control-plane).
