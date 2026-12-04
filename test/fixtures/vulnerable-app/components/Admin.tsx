"use client";
import { createClient } from "@supabase/supabase-js";
import { useEffect, useState } from "react";

const sb = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);

export default function Admin() {
  const [rows, setRows] = useState<any[]>([]);
  useEffect(() => { sb.from("profiles").select("*").then((r) => setRows(r.data ?? [])); }, []);
  return <pre>{JSON.stringify(rows)}</pre>;
}
