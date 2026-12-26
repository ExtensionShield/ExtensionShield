// Tries two mirrors of its own word list.
async function loadWords(mirrors) {
  for (const mirror of mirrors) {
    try {
      const reply = await fetch(mirror + '/words.json');
      break;
    } catch (error) {
      console.log(error);
    }
  }
}
