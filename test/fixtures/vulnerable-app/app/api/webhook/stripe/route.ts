import { supabaseAdmin } from "@/lib/admin";

export async function POST(req: Request) {
  const event = await req.json();
  if (event.type === "checkout.session.completed") {
    await supabaseAdmin.from("profiles").update({ role: "pro" }).eq("id", event.data.object.client_reference_id);
  }
  return new Response("ok");
}
