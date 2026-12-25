/** Hands a file to the browser's download. */
export function saveDownload(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.rel = 'noopener';
  document.body.append(a);
  a.click();
  a.remove();
  // Some browsers read the URL after click() returns: free it a little later.
  setTimeout(() => {
    URL.revokeObjectURL(url);
  }, 10_000);
}
