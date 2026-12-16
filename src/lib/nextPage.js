//where to go after signing in, taken from links like /signin?next=/posts/123
//only plain paths like /posts/123 are allowed, so a link can't send people to another site
export function getNextPage(){
  const next = new URLSearchParams(window.location.search).get('next')
  return /^(\/[\w-]+)+$/.test(next) ? next : '/'
}
