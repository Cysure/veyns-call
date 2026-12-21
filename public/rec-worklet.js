// Runs in the audio thread. Takes the two mono inputs merged into a stereo signal
// (left: my microphone, right: the other person) and hands blocks to the page.
class CallTap extends AudioWorkletProcessor {
  process(inputs) {
    const input = inputs[0];
    if (input && input.length) {
      const left = input[0], right = input[1] || input[0];
      this.port.postMessage([left.slice(0), right.slice(0)]);
    }
    return true;
  }
}
registerProcessor('call-tap', CallTap);
