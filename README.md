# Solar One onboarding API

Requires Node.js 22 or newer. The local backend listens on port 8787. The frontend runs at http://localhost:8080 and proxies /api/solar-one/ to this service.

Copy .env.example to .env, set the Supabase publishable key, and run:

```powershell
npm start
```

Start the frontend with `npm run dev` in `C:\rn\pixel-perfect-replica-35`. Use http://localhost:8080 in the browser so the origin matches APP_ORIGIN. To check Supabase Auth connectivity, open http://localhost:8080/api/solar-one/health. A successful response only checks that Supabase accepts the configured project URL and key.

## Supabase database

The application table and its row-level security policies were applied through the Supabase Dashboard to `mabiconserp` (`ypvysarmndwkvbtqdcaf`).

`public.solar_one_applications` stores the application ID, submission timestamp, name, phone number, position, all entered fields in `details` (JSONB), and the validated photograph in `photo_data` (bytea) with its MIME type in `photo_type`. Photos are limited to 2 MiB and must be JPEG, PNG or WebP. The table has a nullable `user_id` for any future authenticated flow.

The anonymous role can insert the six payload columns. It has no read, update or delete privileges. Authenticated reads require `app_metadata.solar_one_role = hr` through row-level security.

The public joining form at / needs no account. HR signs in at /admin using a Supabase Auth account with `solar_one_role` set to `hr` in trusted app_metadata. The API verifies the role with Supabase for the list, application details, and photograph. The list does not include the photograph bytes. The photo endpoint serves JPEG, PNG or WebP through the same-origin HR session with no caching.

A submission is a multipart POST to /api/solar-one/applications with a JSON string in `details` and a file in `photo`. The application fields and photograph are inserted into a single row so a failed write cannot leave a separate uploaded photo.

## Local HR invitations

The Supabase project currently uses http://localhost:3000 as its Auth Site URL. For an invitation sent from the dashboard, run `npm run invite:redirect` alongside the frontend and API. Open the invitation on the computer running the portal. The loopback redirect opens http://localhost:8080/admin so the invited HR user can set a password with their Supabase invitation session.

## Production

Run this backend on a Node host. Route the frontend site's `/api/solar-one/` requests to it from the same HTTPS origin. Keep the request path and Origin header, and forward Set-Cookie back to the browser. Set APP_ORIGIN to the public HTTPS origin and configure the Supabase URL and publishable key on the backend host.
