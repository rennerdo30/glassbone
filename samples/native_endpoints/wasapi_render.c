/* SPDX-License-Identifier: GPL-2.0-only */
/* Open a real shared WASAPI stream and exercise its buffer without starting playback. */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include "report.h"

#define BOOT_RETRY_WINDOW_MS 11500ULL
#define BOOT_RETRY_SLEEP_MS  200U

static BOOL is_transient_com_hr(HRESULT hr)
{
	DWORD code = (DWORD)hr;

	return code == 0x80070002UL || /* ERROR_FILE_NOT_FOUND */
	       code == 0x800706BAUL || /* RPC_S_SERVER_UNAVAILABLE */
	       code == 0x80080005UL || /* CO_E_SERVER_EXEC_FAILURE */
	       code == 0x80070422UL || /* ERROR_SERVICE_DISABLED */
	       code == 0x80070426UL;   /* ERROR_SERVICE_NOT_ACTIVE */
}

static BOOL is_transient_enum_hr(HRESULT hr)
{
	DWORD code = (DWORD)hr;

	return is_transient_com_hr(hr) ||
	       code == 0x80070490UL || /* ERROR_NOT_FOUND / E_NOTFOUND */
	       code == 0x88890010UL;   /* AUDCLNT_E_SERVICE_NOT_RUNNING */
}

static BOOL is_transient_audio_hr(HRESULT hr)
{
	DWORD code = (DWORD)hr;

	return is_transient_enum_hr(hr) ||
	       code == 0x8889000FUL;   /* AUDCLNT_E_ENDPOINT_CREATE_FAILED */
}

void mainCRTStartup(void)
{
	const char *stage = "audio.com";
	HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
	UINT count = 0;
	UINT32 frames = 0;
	BOOL saw_count = FALSE;
	ULONGLONG deadline;

	if (FAILED(hr))
		goto done;

	deadline = GetTickCount64() + BOOT_RETRY_WINDOW_MS;
	for (;;) {
		IMMDeviceEnumerator *enumerator = NULL;
		IMMDeviceCollection *devices = NULL;
		IMMDevice *endpoint = NULL;
		IAudioClient *client = NULL;
		IAudioRenderClient *render = NULL;
		WAVEFORMATEX *format = NULL;
		BYTE *buffer = NULL;
		BOOL retryable = FALSE;

		count = 0;
		frames = 0;
		saw_count = FALSE;

		stage = "audio.enumerator";
		hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL,
				      &IID_IMMDeviceEnumerator, (void **)&enumerator);
		if (FAILED(hr) || !enumerator) {
			retryable = FAILED(hr) && is_transient_com_hr(hr);
			goto attempt_cleanup;
		}

		stage = "audio.enumerate";
		hr = IMMDeviceEnumerator_EnumAudioEndpoints(enumerator, eRender,
							    DEVICE_STATE_ACTIVE, &devices);
		if (FAILED(hr) || !devices) {
			retryable = FAILED(hr) && is_transient_enum_hr(hr);
			goto attempt_cleanup;
		}

		stage = "audio.count";
		hr = IMMDeviceCollection_GetCount(devices, &count);
		if (FAILED(hr)) {
			retryable = is_transient_enum_hr(hr);
			goto attempt_cleanup;
		}
		saw_count = TRUE;

		stage = "audio.endpoint";
		if (!count) {
			hr = HRESULT_FROM_WIN32(ERROR_NOT_FOUND);
			retryable = TRUE;
			goto attempt_cleanup;
		}
		hr = IMMDeviceCollection_Item(devices, 0, &endpoint);
		if (FAILED(hr) || !endpoint) {
			retryable = FAILED(hr) && is_transient_enum_hr(hr);
			goto attempt_cleanup;
		}

		stage = "audio.activate";
		hr = IMMDevice_Activate(endpoint, &IID_IAudioClient, CLSCTX_ALL,
					NULL, (void **)&client);
		if (FAILED(hr) || !client) {
			retryable = FAILED(hr) && is_transient_audio_hr(hr);
			goto attempt_cleanup;
		}

		stage = "audio.format";
		hr = IAudioClient_GetMixFormat(client, &format);
		if (FAILED(hr) || !format || !format->nChannels ||
		    !format->nSamplesPerSec || !format->nBlockAlign) {
			retryable = FAILED(hr) && is_transient_audio_hr(hr);
			goto attempt_cleanup;
		}

		stage = "audio.initialize";
		hr = IAudioClient_Initialize(client, AUDCLNT_SHAREMODE_SHARED,
					     0, 0, 0, format, NULL);
		if (FAILED(hr)) {
			retryable = is_transient_audio_hr(hr);
			goto attempt_cleanup;
		}

		stage = "audio.size";
		hr = IAudioClient_GetBufferSize(client, &frames);
		if (FAILED(hr) || !frames)
			goto attempt_cleanup;

		stage = "audio.service";
		hr = IAudioClient_GetService(client, &IID_IAudioRenderClient, (void **)&render);
		if (FAILED(hr) || !render)
			goto attempt_cleanup;

		stage = "audio.buffer";
		hr = IAudioRenderClient_GetBuffer(render, 1, &buffer);
		if (FAILED(hr) || !buffer)
			goto attempt_cleanup;

		stage = "audio.release";
		hr = IAudioRenderClient_ReleaseBuffer(render, 1, AUDCLNT_BUFFERFLAGS_SILENT);
		if (SUCCEEDED(hr))
			stage = NULL;

attempt_cleanup:
		if (render)
			IAudioRenderClient_Release(render);
		if (format)
			CoTaskMemFree(format);
		if (client)
			IAudioClient_Release(client);
		if (endpoint)
			IMMDevice_Release(endpoint);
		if (devices)
			IMMDeviceCollection_Release(devices);
		if (enumerator)
			IMMDeviceEnumerator_Release(enumerator);

		if (!stage)
			break;
		if (retryable) {
			ULONGLONG now = GetTickCount64();

			if (now < deadline) {
				ULONGLONG rem = deadline - now;

				Sleep(rem < (ULONGLONG)BOOT_RETRY_SLEEP_MS ?
				      (DWORD)rem : BOOT_RETRY_SLEEP_MS);
				continue;
			}
		}
		break;
	}

	/* A success code with an unusable out parameter is a failed probe. */
	if (stage && SUCCEEDED(hr))
		hr = E_UNEXPECTED;
	CoUninitialize();
done:
	if (saw_count)
		report("audio.active", 0, count);
	report(stage ? stage : "audio.render", stage ? (DWORD)hr : 0, stage ? 0 : frames);
	ExitProcess(stage ? 1 : 0);
}
