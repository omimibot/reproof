const theme = document.getElementById('theme');
const dark = document.getElementById('dark');
theme.hidden = false;
theme.onclick = () => {
  dark.media = window.matchMedia(dark.media).matches ? 'not all' : 'all';
};

const filters = document.querySelector('[role=group]');
if (filters) {
  const cards = document.querySelectorAll('details');
  const chips = filters.querySelectorAll('button');
  filters.hidden = false;
  for (const chip of chips) {
    chip.onclick = () => {
      for (const button of chips) {
        button.setAttribute('aria-pressed', String(button === chip));
      }
      const filter = chip.dataset.filter;
      let visible = 0;
      for (const card of cards) {
        card.hidden = !(filter === 'all' || filter === card.dataset.complexity ||
          (filter === 'verified' && card.dataset.verified === 'true'));
        if (!card.hidden) visible++;
      }
      document.getElementById('empty').hidden = visible !== 0;
    };
  }
}
