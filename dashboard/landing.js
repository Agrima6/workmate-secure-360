// A light fade-in as sections come into view.
if ('IntersectionObserver' in window) {
  document.documentElement.classList.add('js');
  const seen = new IntersectionObserver(list => list.forEach(e => { if (e.isIntersecting) { e.target.classList.add('in'); seen.unobserve(e.target); } }));
  document.querySelectorAll('.reveal').forEach(el => seen.observe(el));
}
