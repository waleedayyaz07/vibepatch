"use server";
import { supabaseAdmin } from "@/lib/admin";

export async function saveProfile(data: any) {
  await supabaseAdmin.from("profiles").update(data).eq("id", data.id);
}
