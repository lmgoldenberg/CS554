export function sleep(ms) { //for the api, sleeps for the input in ms, https://stackoverflow.com/questions/951021/what-is-the-javascript-version-of-sleep
    return new Promise(resolve => setTimeout(resolve, ms));
}