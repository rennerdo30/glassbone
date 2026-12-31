// SPDX-License-Identifier: GPL-2.0-only
/*
 * The clipboard of Windows, for the one of Linux.
 *
 * An ordinary program without a window that can be seen. `gbctl` starts it on the user's desktop and talks with it through its
 * standard input and output; crates/gbctl/src/clipboard.rs has the other end. Contents go over only when somebody pastes: what
 * Linux has is put into the clipboard without data, and Windows asks for the data when a program wants it (WM_RENDERFORMAT).
 *
 * The program ends with its input.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <shellapi.h>
#include <shlobj.h>

/* What a message is about; the numbers are those of clipboard.rs. */
enum what { TEXT = 1, HTML, RICH_TEXT, PICTURE, FILES, SECRET, WHATS };

enum kind { HAVE = 1, WANT, DATA };

struct head {
	UINT32 kind, what, number, size;
};

struct message {
	struct head head;
	BYTE data[];
};

#define WM_MESSAGE       (WM_APP + 1) /* lParam: a struct message, for the receiver to free */
#define TIME_TO_ANSWER   20000        /* ms, that a program waits which pastes */
#define TRIES_TO_OPEN    25           /* another program has the clipboard open for a moment */
#define PAUSE            20           /* ms */

static HWND window;
static HANDLE input, output;
static UINT format_html, format_rich_text, format_png, format_drop_effect, format_not_watched, format_in_history, format_in_cloud;

/* The one question that the window waits for. The window has a lock on `answer` only for a moment. */
static CRITICAL_SECTION lock;
static HANDLE answered;
static UINT32 last_number;
static struct message *answer;

/* ---- GDI+: pictures, by the functions for C ---- */

struct start_input {
	UINT32 version;
	void *debug;
	BOOL no_thread, no_codecs;
};

struct picture_data {
	UINT width, height;
	INT stride;
	INT format;
	void *pixels;
	UINT_PTR reserved;
};

#define PIXELS_ARGB 0x0026200AL
#define FOR_READING 1U

typedef void picture;

int WINAPI GdiplusStartup(ULONG_PTR *token, const struct start_input *in, void *out);
int WINAPI GdipCreateBitmapFromStream(IStream *stream, picture **out);
int WINAPI GdipCreateBitmapFromGdiDib(const BITMAPINFO *info, void *pixels, picture **out);
int WINAPI GdipGetImageWidth(picture *p, UINT *width);
int WINAPI GdipGetImageHeight(picture *p, UINT *height);
int WINAPI GdipBitmapLockBits(picture *p, const RECT *part, UINT flags, INT format, struct picture_data *data);
int WINAPI GdipBitmapUnlockBits(picture *p, struct picture_data *data);
int WINAPI GdipSaveImageToStream(picture *p, IStream *stream, const CLSID *encoder, const void *parameters);
int WINAPI GdipDisposeImage(picture *p);

static const CLSID png_encoder = { 0x557cf406, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };

/* ---- Messages ---- */

static BOOL read_all(void *to, DWORD size)
{
	DWORD got;

	for (; size; size -= got, to = (BYTE *)to + got)
		if (!ReadFile(input, to, size, &got, NULL) || !got)
			return FALSE;
	return TRUE;
}

static void write_all(const void *from, DWORD size)
{
	DWORD done;

	for (; size; size -= done, from = (const BYTE *)from + done)
		if (!WriteFile(output, from, size, &done, NULL))
			return; /* the input ends as well then */
}

/* Only the window sends. */
static void send(UINT32 kind, UINT32 what, UINT32 number, const void *data, SIZE_T size)
{
	const struct head head = { kind, what, number, (UINT32)size };

	write_all(&head, sizeof(head));
	write_all(data, (DWORD)size);
}

static void take_answer(struct message *m)
{
	EnterCriticalSection(&lock);
	if (m->head.number == last_number) {
		free(answer);
		answer = m;
		SetEvent(answered);
	} else {
		free(m); /* nobody waits for it any more */
	}
	LeaveCriticalSection(&lock);
}

static DWORD WINAPI reader(void *unused)
{
	struct head head;

	(void)unused;
	while (read_all(&head, sizeof(head))) {
		struct message *m = malloc(sizeof(*m) + head.size);

		if (!m || !read_all(m->data, head.size))
			break;
		m->head = head;
		if (head.kind == DATA)
			take_answer(m);
		else if (!PostMessageW(window, WM_MESSAGE, 0, (LPARAM)m))
			free(m);
	}
	PostMessageW(window, WM_CLOSE, 0, 0);
	return 0;
}

/* NULL when Linux has nothing or does not answer. The caller frees it. */
static struct message *ask(enum what what)
{
	struct message *m = NULL;
	UINT32 number;

	EnterCriticalSection(&lock);
	number = ++last_number;
	ResetEvent(answered);
	LeaveCriticalSection(&lock);
	send(WANT, what, number, NULL, 0);
	WaitForSingleObject(answered, TIME_TO_ANSWER);
	EnterCriticalSection(&lock);
	m = answer;
	answer = NULL;
	last_number++;
	LeaveCriticalSection(&lock);
	if (m && !m->head.size) {
		free(m);
		m = NULL;
	}
	return m;
}

/* ---- From Linux ---- */

static HGLOBAL global_of(const void *data, SIZE_T size, SIZE_T zeros)
{
	HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, size + zeros);

	if (h) {
		memcpy(GlobalLock(h), data, size);
		GlobalUnlock(h);
	}
	return h;
}

static HGLOBAL text_of(const struct message *m)
{
	const int chars = MultiByteToWideChar(CP_UTF8, 0, (const char *)m->data, (int)m->head.size, NULL, 0);
	HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, (chars + 1) * sizeof(WCHAR));

	if (h) {
		MultiByteToWideChar(CP_UTF8, 0, (const char *)m->data, (int)m->head.size, GlobalLock(h), chars);
		GlobalUnlock(h);
	}
	return h;
}

/* A line for each file becomes the list behind a DROPFILES: each name ends with a zero, and the list with another one. */
static HGLOBAL files_of(const struct message *m)
{
	const int chars = MultiByteToWideChar(CP_UTF8, 0, (const char *)m->data, (int)m->head.size, NULL, 0);
	HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, sizeof(DROPFILES) + (chars + 2) * sizeof(WCHAR));
	DROPFILES *files;
	WCHAR *names;
	int i;

	if (!h)
		return NULL;
	files = GlobalLock(h);
	files->pFiles = sizeof(*files);
	files->fWide = TRUE;
	names = (WCHAR *)(files + 1);
	MultiByteToWideChar(CP_UTF8, 0, (const char *)m->data, (int)m->head.size, names, chars);
	for (i = 0; i < chars; i++)
		if (names[i] == L'\n')
			names[i] = 0;
	GlobalUnlock(h);
	return h;
}

/* Programs take no notice of the transparency of such a picture, so it lies on white here. */
static void put_on_white(const BYTE *from, BYTE *to, UINT width)
{
	UINT x, c;

	for (x = 0; x < width; x++, from += 4, to += 4) {
		for (c = 0; c < 3; c++)
			to[c] = (BYTE)((from[c] * from[3] + 255 * (255 - from[3]) + 127) / 255);
		to[3] = 255;
	}
}

static HGLOBAL dib_of(const struct message *m)
{
	struct picture_data data = { 0 };
	picture *p = NULL;
	IStream *stream;
	HGLOBAL file = global_of(m->data, m->head.size, 0), h = NULL;
	RECT all = { 0 };
	UINT width, height, y;

	if (!file || CreateStreamOnHGlobal(file, TRUE, &stream) != S_OK)
		return NULL;
	if (!GdipCreateBitmapFromStream(stream, &p) && !GdipGetImageWidth(p, &width) && !GdipGetImageHeight(p, &height)) {
		all.right = (LONG)width; /* GDI+ has the width and the height here */
		all.bottom = (LONG)height;
		if (!GdipBitmapLockBits(p, &all, FOR_READING, PIXELS_ARGB, &data))
			h = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, sizeof(BITMAPINFOHEADER) + (SIZE_T)width * height * 4);
	}
	if (h) {
		BITMAPINFOHEADER *info = GlobalLock(h);

		info->biSize = sizeof(*info);
		info->biWidth = (LONG)width;
		info->biHeight = (LONG)height;
		info->biPlanes = 1;
		info->biBitCount = 32;
		info->biSizeImage = width * height * 4;
		for (y = 0; y < height; y++) /* the lowest line comes first */
			put_on_white((const BYTE *)data.pixels + (INT_PTR)data.stride * y,
				     (BYTE *)(info + 1) + (SIZE_T)width * 4 * (height - 1 - y), width);
		GlobalUnlock(h);
	}
	if (data.pixels)
		GdipBitmapUnlockBits(p, &data);
	if (p)
		GdipDisposeImage(p);
	IStream_Release(stream);
	return h;
}

/* A program pastes, and the clipboard is open. */
static void render(UINT format)
{
	enum what what = format == CF_UNICODETEXT ? TEXT : format == format_html ? HTML : format == format_rich_text ? RICH_TEXT :
			 format == CF_HDROP ? FILES : PICTURE;
	struct message *m = ask(what);
	HGLOBAL h;

	if (!m)
		return;
	h = format == CF_UNICODETEXT ? text_of(m) : format == CF_HDROP ? files_of(m) : format == CF_DIB ? dib_of(m) :
	    global_of(m->data, m->head.size, format != format_png);
	free(m);
	if (h && !SetClipboardData(format, h))
		GlobalFree(h);
}

static BOOL open_clipboard(void)
{
	int i;

	for (i = 0; i < TRIES_TO_OPEN; i++) {
		if (OpenClipboard(window))
			return TRUE;
		Sleep(PAUSE);
	}
	return FALSE;
}

static void put_number(UINT format, DWORD number)
{
	HGLOBAL h = global_of(&number, sizeof(number), 0);

	if (h && !SetClipboardData(format, h))
		GlobalFree(h);
}

static void linux_has(const struct message *m)
{
	const UINT32 *what = (const UINT32 *)m->data;
	UINT32 i, count = m->head.size / sizeof(*what);

	if ((!count && GetClipboardOwner() != window) || !open_clipboard())
		return;
	EmptyClipboard();
	for (i = 0; i < count; i++) {
		switch (what[i]) {
		case TEXT:
			SetClipboardData(CF_UNICODETEXT, NULL);
			break;
		case HTML:
			SetClipboardData(format_html, NULL);
			break;
		case RICH_TEXT:
			SetClipboardData(format_rich_text, NULL);
			break;
		case PICTURE:
			SetClipboardData(format_png, NULL);
			SetClipboardData(CF_DIB, NULL);
			break;
		case FILES:
			SetClipboardData(CF_HDROP, NULL);
			put_number(format_drop_effect, DROPEFFECT_COPY);
			break;
		case SECRET:
			put_number(format_not_watched, 0);
			put_number(format_in_history, 0);
			put_number(format_in_cloud, 0);
			break;
		}
	}
	CloseClipboard();
}

/* ---- From Windows ---- */

static BOOL has(UINT format)
{
	return IsClipboardFormatAvailable(format);
}

static void tell_linux(void)
{
	UINT32 list[WHATS];
	UINT32 count = 0;

	if (GetClipboardOwner() == window)
		return;
	if (has(CF_UNICODETEXT))
		list[count++] = TEXT;
	if (has(format_html))
		list[count++] = HTML;
	if (has(format_rich_text))
		list[count++] = RICH_TEXT;
	if (has(format_png) || has(CF_DIB))
		list[count++] = PICTURE;
	if (has(CF_HDROP))
		list[count++] = FILES;
	if (count && has(format_not_watched))
		list[count++] = SECRET;
	send(HAVE, 0, 0, list, count * sizeof(*list));
}

static void give_bytes(const struct head *question, UINT format, BOOL is_text)
{
	HGLOBAL h = GetClipboardData(format);
	const void *data = h ? GlobalLock(h) : NULL;
	SIZE_T size = data ? GlobalSize(h) : 0;

	if (is_text)
		size = strnlen(data ? data : "", size);
	send(DATA, question->what, question->number, data, size);
	if (data)
		GlobalUnlock(h);
}

/* As UTF-8, up to the zero at the end */
static void give_text(const struct head *question, const WCHAR *text, SIZE_T chars)
{
	const int size = chars ? WideCharToMultiByte(CP_UTF8, 0, text, (int)chars, NULL, 0, NULL, NULL) : 0;
	char *out = malloc((SIZE_T)size + 1);

	if (out && size)
		WideCharToMultiByte(CP_UTF8, 0, text, (int)chars, out, size, NULL, NULL);
	send(DATA, question->what, question->number, out, out ? size : 0);
	free(out);
}

static void give_unicode(const struct head *question)
{
	HGLOBAL h = GetClipboardData(CF_UNICODETEXT);
	const WCHAR *text = h ? GlobalLock(h) : NULL;

	give_text(question, text, text ? wcsnlen(text, GlobalSize(h) / sizeof(WCHAR)) : 0);
	if (text)
		GlobalUnlock(h);
}

static void give_files(const struct head *question)
{
	HDROP files = GetClipboardData(CF_HDROP);
	const UINT count = files ? DragQueryFileW(files, ~0U, NULL, 0) : 0;
	SIZE_T chars = 0;
	WCHAR *names, *at;
	UINT i;

	for (i = 0; i < count; i++)
		chars += DragQueryFileW(files, i, NULL, 0) + 1;
	names = at = malloc((chars + 1) * sizeof(WCHAR));
	for (i = 0; names && i < count; i++) {
		at += DragQueryFileW(files, i, at, (UINT)(names + chars + 1 - at));
		*at++ = L'\n';
	}
	give_text(question, names, names ? (SIZE_T)(at - names) : 0);
	free(names);
}

static void *pixels_of(BITMAPINFO *info)
{
	const BITMAPINFOHEADER *h = &info->bmiHeader;
	DWORD colors = h->biClrUsed;

	if (!colors && h->biBitCount <= 8)
		colors = 1U << h->biBitCount;
	if (h->biCompression == BI_BITFIELDS && h->biSize == sizeof(*h))
		colors += 3; /* the masks */
	return (BYTE *)info + h->biSize + colors * sizeof(RGBQUAD);
}

static void give_picture(const struct head *question)
{
	HGLOBAL h = GetClipboardData(CF_DIB), file = NULL;
	BITMAPINFO *info = h ? GlobalLock(h) : NULL;
	IStream *stream = NULL;
	picture *p = NULL;
	STATSTG stat = { 0 };

	if (info && CreateStreamOnHGlobal(NULL, TRUE, &stream) == S_OK && !GdipCreateBitmapFromGdiDib(info, pixels_of(info), &p) &&
	    !GdipSaveImageToStream(p, stream, &png_encoder, NULL) && IStream_Stat(stream, &stat, STATFLAG_NONAME) == S_OK)
		GetHGlobalFromStream(stream, &file);
	send(DATA, question->what, question->number, file ? GlobalLock(file) : NULL, file ? (SIZE_T)stat.cbSize.QuadPart : 0);
	if (file)
		GlobalUnlock(file);
	if (p)
		GdipDisposeImage(p);
	if (stream)
		IStream_Release(stream);
	if (info)
		GlobalUnlock(h);
}

static void linux_wants(const struct head *question)
{
	if (!open_clipboard()) {
		send(DATA, question->what, question->number, NULL, 0);
		return;
	}
	switch (question->what) {
	case TEXT:
		give_unicode(question);
		break;
	case HTML:
		give_bytes(question, format_html, TRUE);
		break;
	case RICH_TEXT:
		give_bytes(question, format_rich_text, TRUE);
		break;
	case PICTURE:
		if (has(format_png))
			give_bytes(question, format_png, FALSE);
		else
			give_picture(question);
		break;
	case FILES:
		give_files(question);
		break;
	default:
		send(DATA, question->what, question->number, NULL, 0);
	}
	CloseClipboard();
}

static LRESULT CALLBACK handle(HWND w, UINT message, WPARAM wide, LPARAM longer)
{
	struct message *m = (struct message *)longer;

	switch (message) {
	case WM_MESSAGE:
		if (m->head.kind == HAVE)
			linux_has(m);
		else if (m->head.kind == WANT)
			linux_wants(&m->head);
		free(m);
		return 0;
	case WM_CLIPBOARDUPDATE:
		tell_linux();
		return 0;
	case WM_RENDERFORMAT:
		render((UINT)wide);
		return 0;
	case WM_DESTROY:
		PostQuitMessage(0);
		return 0;
	}
	return DefWindowProcW(w, message, wide, longer);
}

int WINAPI wWinMain(HINSTANCE self, HINSTANCE before, PWSTR line, int show)
{
	const WNDCLASSW class = { .lpfnWndProc = handle, .hInstance = self, .lpszClassName = L"GlassboneClipboard" };
	const struct start_input start = { .version = 1 };
	ULONG_PTR token;
	MSG message;

	(void)before;
	(void)line;
	(void)show;
	input = GetStdHandle(STD_INPUT_HANDLE);
	output = GetStdHandle(STD_OUTPUT_HANDLE);
	InitializeCriticalSection(&lock);
	answered = CreateEventW(NULL, TRUE, FALSE, NULL);
	format_html = RegisterClipboardFormatW(L"HTML Format");
	format_rich_text = RegisterClipboardFormatW(L"Rich Text Format");
	format_png = RegisterClipboardFormatW(L"PNG");
	format_drop_effect = RegisterClipboardFormatW(L"Preferred DropEffect");
	format_not_watched = RegisterClipboardFormatW(L"ExcludeClipboardContentFromMonitorProcessing");
	format_in_history = RegisterClipboardFormatW(L"CanIncludeInClipboardHistory");
	format_in_cloud = RegisterClipboardFormatW(L"CanUploadToCloudClipboard");
	if (GdiplusStartup(&token, &start, NULL) || !RegisterClassW(&class))
		return 1;
	window = CreateWindowExW(0, class.lpszClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, self, NULL);
	if (!window || !AddClipboardFormatListener(window) || !CreateThread(NULL, 0, reader, NULL, 0, NULL))
		return 1;
	while (GetMessageW(&message, NULL, 0, 0) > 0)
		DispatchMessageW(&message);
	return 0;
}
