# Testing `vibepatch verify` against a real Supabase project

1. Create a free project at https://supabase.com (a throwaway one you own).
2. SQL Editor → paste `schema.sql` → Run.
3. Settings → API: copy the Project URL and the `anon` public key.
4. Create `.env` in this folder (verify only tests URLs found in your own project files):

       VITE_SUPABASE_URL=https://<ref>.supabase.co
       VITE_SUPABASE_ANON_KEY=<anon public key>

5. Run from the repo root:

       npx vibepatch verify examples/supabase-verify-test \
         --supabase-url https://<ref>.supabase.co --i-own <ref>.supabase.co --allow-writes

Expected: `demo_rls_off` and `demo_open_policy` are proven readable and writable by anonymous users;
`demo_safe` is not flagged. Delete the project afterwards. Never put the `service_role` key anywhere.
