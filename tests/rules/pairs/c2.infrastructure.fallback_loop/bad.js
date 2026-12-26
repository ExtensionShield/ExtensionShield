// Asks generated hosts for commands until one answers.
async function askForCommands(hosts) {
  for (const host of hosts) {
    try {
      const reply = await fetch(host + '/next');
      break;
    } catch (error) {
      console.log(error);
    }
  }
}
