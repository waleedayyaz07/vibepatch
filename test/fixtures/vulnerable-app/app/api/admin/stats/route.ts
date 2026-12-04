import { supabaseAdmin } from "@/lib/admin";

export async function GET() {
  const { data } = await supabaseAdmin.from("profiles").select("id, role");
  return Response.json(data);
}
