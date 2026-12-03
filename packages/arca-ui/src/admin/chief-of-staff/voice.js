const CHIEF_AUDIO_LIMIT = 2_000_000;

async function recordChiefAudio(view, signal, onStart) {
  if (!view.MediaRecorder || !view.navigator.mediaDevices?.getUserMedia) {
    throw new Error('O microfone está indisponível. Você pode escrever sua mensagem.');
  }
  const stream = await view.navigator.mediaDevices.getUserMedia({ audio: true }).catch(() => {
    throw new Error('Não foi possível acessar o microfone. Você pode escrever sua mensagem.');
  });
  try {
    if (signal.aborted) return null;
    const recorder = new view.MediaRecorder(stream);
    const chunks = [];
    let size = 0;
    let failed = false;
    const stop = () => {
      if (recorder.state !== 'inactive') recorder.stop();
    };
    const release = () => {
      stop();
      for (const track of stream.getTracks()) track.stop();
    };
    const finished = new Promise((resolve) => {
      recorder.addEventListener('dataavailable', ({ data }) => {
        size += data.size;
        if (size > CHIEF_AUDIO_LIMIT) stop();
        else if (data.size) chunks.push(data);
      });
      recorder.addEventListener('error', () => {
        failed = true;
        resolve();
      }, { once: true });
      recorder.addEventListener('stop', resolve, { once: true });
    });
    recorder.start(250);
    signal.addEventListener('abort', release, { once: true });
    const limit = view.setTimeout(stop, 30_000);
    onStart(stop);
    try {
      await finished;
    } finally {
      view.clearTimeout(limit);
      signal.removeEventListener('abort', release);
    }
    if (signal.aborted) return null;
    if (size > CHIEF_AUDIO_LIMIT) throw new Error('O áudio ficou grande demais. Grave uma mensagem mais curta.');
    if (failed || !size || !recorder.mimeType.startsWith('audio/')) {
      throw new Error('Não foi possível gravar o áudio. Tente novamente ou escreva sua mensagem.');
    }
    return new Blob(chunks, { type: recorder.mimeType });
  } finally {
    for (const track of stream.getTracks()) track.stop();
  }
}

function encodeChiefAudio(view, blob) {
  return new Promise((resolve, reject) => {
    const reader = new view.FileReader();
    reader.addEventListener('load', () => resolve({
      mimeType: blob.type, data: reader.result.split(',')[1],
    }), { once: true });
    reader.addEventListener('error', reject, { once: true });
    reader.readAsDataURL(blob);
  });
}
