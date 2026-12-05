function handler(userInput) {
  const result = eval(userInput);
  const fn = new Function("return " + userInput);
  setTimeout("doThing()", 10);
  window.location = "javascript:alert(1)";
  return result + fn;
}
module.exports = { handler };
