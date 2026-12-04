import { createClient } from "@/lib/supabase-server";

export async function GET(req: Request, { params }: { params: { id: string } }) {
  const supabase = createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return Response.json({ error: "Unauthorized" }, { status: 401 });
  const { data } = await supabase.from("notes").select("*").eq("id", params.id).eq("user_id", user.id).single();
  return Response.json(data);
}
