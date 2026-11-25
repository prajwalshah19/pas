document.addEventListener('click', async event => {
    const button = event.target.closest('[data-copy]');
    if (!button) return;
    const field = document.getElementById(button.dataset.copy);
    const status = document.getElementById('copy-status');
    try {
        await navigator.clipboard.writeText(field.value ?? field.textContent);
        button.dataset.copied = '';
        clearTimeout(button.copiedTimer);
        button.copiedTimer = setTimeout(() => delete button.dataset.copied, 1500);
        status.dataset.kind = 'ok';
        if (button.tagName === 'A') { status.textContent = 'Message copied, in case the app opens without it.'; return; }
        status.textContent = (button.getAttribute('aria-label') || button.textContent).replace(/^Copy /i, '') + ' copied.';
    } catch {
        if (field.select) { field.focus(); field.select(); }
        else { const range = document.createRange(); range.selectNodeContents(field); const sel = getSelection(); sel.removeAllRanges(); sel.addRange(range); }
        status.dataset.kind = 'error';
        status.textContent = 'Use your browser’s Copy command for the selected text.';
    }
});
