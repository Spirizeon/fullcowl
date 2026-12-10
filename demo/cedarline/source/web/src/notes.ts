export function noteTitle(body: string): string {
  return body.trim().slice(0, 80);
}
