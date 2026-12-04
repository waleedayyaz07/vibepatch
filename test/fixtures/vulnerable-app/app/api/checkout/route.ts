import { stripe } from "@/lib/stripe";

export async function POST(req: Request) {
  const { amount, name } = await req.json();
  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [{ price_data: { currency: "usd", product_data: { name }, unit_amount: amount }, quantity: 1 }],
    success_url: "https://example.com/ok",
  });
  return Response.json({ url: session.url });
}
