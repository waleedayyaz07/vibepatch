import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/admin";

export async function GET(req: Request, { params }: { params: { id: string } }) {
  const { data } = await supabaseAdmin.from("notes").select("*").eq("id", params.id).single();
  return NextResponse.json(data);
}

export async function DELETE(req: Request, { params }: { params: { id: string } }) {
  await supabaseAdmin.from("notes").delete().eq("id", params.id);
  return NextResponse.json({ ok: true });
}
