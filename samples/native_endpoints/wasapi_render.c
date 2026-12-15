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

void mainCRTStartup(void)
{
	IMMDeviceEnumerator *enumerator = NULL;
	IMMDeviceCollection *devices = NULL;
	IMMDevice *endpoint = NULL;
	IAudioClient *client = NULL;
	IAudioRenderClient *render = NULL;
	WAVEFORMATEX *format = NULL;
	BYTE *buffer = NULL;
	UINT count = 0;
	UINT32 frames = 0;
	const char *stage = "audio.com";
	HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

	if (FAILED(hr))
		goto done;
	stage = "audio.enumerator";
	hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL,
			      &IID_IMMDeviceEnumerator, (void **)&enumerator);
	if (FAILED(hr) || !enumerator)
		goto cleanup;
	stage = "audio.enumerate";
	hr = IMMDeviceEnumerator_EnumAudioEndpoints(enumerator, eRender, DEVICE_STATE_ACTIVE, &devices);
	if (FAILED(hr) || !devices)
		goto cleanup;
	stage = "audio.count";
	hr = IMMDeviceCollection_GetCount(devices, &count);
	if (FAILED(hr))
		goto cleanup;
	report("audio.active", 0, count);
	stage = "audio.endpoint";
	if (!count) {
		hr = HRESULT_FROM_WIN32(ERROR_NOT_FOUND);
		goto cleanup;
	}
	hr = IMMDeviceCollection_Item(devices, 0, &endpoint);
	if (FAILED(hr) || !endpoint)
		goto cleanup;
	stage = "audio.activate";
	hr = IMMDevice_Activate(endpoint, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&client);
	if (FAILED(hr) || !client)
		goto cleanup;
	stage = "audio.format";
	hr = IAudioClient_GetMixFormat(client, &format);
	if (FAILED(hr) || !format || !format->nChannels || !format->nSamplesPerSec || !format->nBlockAlign)
		goto cleanup;
	stage = "audio.initialize";
	hr = IAudioClient_Initialize(client, AUDCLNT_SHAREMODE_SHARED, 0, 0, 0, format, NULL);
	if (FAILED(hr))
		goto cleanup;
	stage = "audio.size";
	hr = IAudioClient_GetBufferSize(client, &frames);
	if (FAILED(hr) || !frames)
		goto cleanup;
	stage = "audio.service";
	hr = IAudioClient_GetService(client, &IID_IAudioRenderClient, (void **)&render);
	if (FAILED(hr) || !render)
		goto cleanup;
	stage = "audio.buffer";
	hr = IAudioRenderClient_GetBuffer(render, 1, &buffer);
	if (FAILED(hr) || !buffer)
		goto cleanup;
	stage = "audio.release";
	hr = IAudioRenderClient_ReleaseBuffer(render, 1, AUDCLNT_BUFFERFLAGS_SILENT);
	if (SUCCEEDED(hr))
		stage = NULL;
cleanup:
	/* A success code with an unusable out parameter is a failed probe. */
	if (stage && SUCCEEDED(hr))
		hr = E_UNEXPECTED;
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
	CoUninitialize();
done:
	report(stage ? stage : "audio.render", stage ? (DWORD)hr : 0, stage ? 0 : frames);
	ExitProcess(stage ? 1 : 0);
}
