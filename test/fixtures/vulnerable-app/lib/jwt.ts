import { jwtDecode } from "jwt-decode";
export function userFromToken(token: string) {
  return jwtDecode<{ sub: string; role: string }>(token);
}
