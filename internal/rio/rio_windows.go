/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package rio

import (
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/windows"
)

const (
	addressSize   = 32
	msgDefer      = 2
	msgCommitOnly = 8
)

type functions struct {
	size                  uint32
	receive               uintptr
	receiveEx             uintptr
	send                  uintptr
	sendEx                uintptr
	closeCompletionQueue  uintptr
	createCompletionQueue uintptr
	createRequestQueue    uintptr
	dequeueCompletion     uintptr
	deregisterBuffer      uintptr
	notify                uintptr
	registerBuffer        uintptr
	resizeCompletionQueue uintptr
	resizeRequestQueue    uintptr
}

type result struct {
	status uint32
	bytes  uint32
	socket uint64
	slot   uint64
}

type descriptor struct {
	id     uintptr
	offset uint32
	length uint32
}

type notification struct {
	kind  uint32
	event windows.Handle
	reset uint32
}

func (f *functions) load(socket windows.Handle) error {
	const getMultipleExtensionFunctionPointer = 0xc8000024
	id := windows.GUID{Data1: 0x8509e081, Data2: 0x96dd, Data3: 0x4005, Data4: [8]byte{0xb1, 0x65, 0x9e, 0x2e, 0xe8, 0xc7, 0x9e, 0x3f}}
	var returned uint32
	err := windows.WSAIoctl(socket, getMultipleExtensionFunctionPointer,
		(*byte)(unsafe.Pointer(&id)), uint32(unsafe.Sizeof(id)),
		(*byte)(unsafe.Pointer(f)), uint32(unsafe.Sizeof(*f)), &returned, nil, 0)
	if err != nil {
		return err
	}
	if f.receiveEx == 0 || f.sendEx == 0 || f.closeCompletionQueue == 0 || f.createCompletionQueue == 0 || f.createRequestQueue == 0 || f.dequeueCompletion == 0 || f.deregisterBuffer == 0 || f.notify == 0 || f.registerBuffer == 0 {
		return ErrUnavailable
	}
	return nil
}

var (
	errCorrupt = E.New("corrupt RIO completion queue")
	// A corrupted completion queue can no longer prove its buffer is unused.
	// Keep such registrations pinned until exit, and stop opening new RIO sockets.
	quarantined sync.Map
)

type queue struct {
	sync.Mutex
	data      []byte
	pin       *runtime.Pinner
	id        uintptr
	cq        uintptr
	event     windows.Handle
	interrupt windows.Handle
	deadline  atomic.Pointer[time.Time]
	armed     bool
	pending   int
}

func (q *queue) open(f *functions, size, capacity int) error {
	data := make([]byte, capacity*size)
	q.pin = new(runtime.Pinner)
	q.pin.Pin(&data[0])
	id, _, err := syscall.SyscallN(f.registerBuffer, uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)))
	if id == 0xffffffff {
		return E.Cause(err, "RIORegisterBuffer")
	}
	q.data = data
	q.id = id
	event, eventErr := windows.CreateEvent(nil, 0, 0, nil)
	if eventErr != nil {
		return eventErr
	}
	q.event = event
	interrupt, eventErr := windows.CreateEvent(nil, 0, 0, nil)
	if eventErr != nil {
		return eventErr
	}
	q.interrupt = interrupt
	n := notification{kind: 1, event: event}
	cq, _, err := syscall.SyscallN(f.createCompletionQueue, uintptr(capacity), uintptr(unsafe.Pointer(&n)))
	if cq == 0 {
		return E.Cause(err, "RIOCreateCompletionQueue")
	}
	q.cq = cq
	return nil
}

func (q *queue) close(f *functions, results []result) {
	// Closesocket cancels the requests asynchronously. Drain them before deregistering the buffer.
	limit := time.Now().Add(time.Second)
	for q.pending > 0 {
		n, err := q.dequeue(f, results)
		if err != nil {
			break
		}
		if n == 0 {
			if time.Now().After(limit) {
				break
			}
			if err := q.wait(f, 100); err != nil {
				time.Sleep(time.Millisecond)
			}
		}
	}
	if q.cq != 0 {
		syscall.SyscallN(f.closeCompletionQueue, q.cq)
	}
	if q.interrupt != 0 {
		windows.CloseHandle(q.interrupt)
	}
	if q.event != 0 {
		windows.CloseHandle(q.event)
	}
	if q.pending != 0 {
		disabled.Store(true)
		quarantined.Store(q.pin, struct{}{})
	} else if q.pin != nil {
		if q.data != nil {
			syscall.SyscallN(f.deregisterBuffer, q.id)
		}
		q.pin.Unpin()
	}
	q.data = nil
}

func (c *conn) post(fn uintptr, q *queue, slot int, size int, more bool) error {
	var flags uintptr
	if more {
		flags = msgDefer
	}
	offset := uint32(slot * c.stride)
	data := descriptor{q.id, offset + addressSize, uint32(size)}
	addr := descriptor{q.id, offset, addressSize}
	ok, _, err := syscall.SyscallN(fn, c.rq, uintptr(unsafe.Pointer(&data)), 1, 0, uintptr(unsafe.Pointer(&addr)), 0, 0, flags, uintptr(slot))
	if ok == 0 {
		return err
	}
	q.pending++
	return nil
}

func (q *queue) dequeue(f *functions, results []result) (int, error) {
	n, _, _ := syscall.SyscallN(f.dequeueCompletion, q.cq, uintptr(unsafe.Pointer(&results[0])), uintptr(len(results)))
	if n > uintptr(len(results)) || n > uintptr(q.pending) {
		return 0, errCorrupt
	}
	q.pending -= int(n)
	return int(n), nil
}

func (q *queue) wait(f *functions, timeout uint32) error {
	// RIONotify permits only one pending notification. A deadline change can wake
	// this wait without consuming that notification.
	if !q.armed {
		status, _, _ := syscall.SyscallN(f.notify, q.cq)
		if status != 0 {
			return E.Cause(windows.Errno(status), "RIONotify")
		}
		q.armed = true
	}
	event, err := windows.WaitForMultipleObjects([]windows.Handle{q.event, q.interrupt}, false, timeout)
	if event == windows.WAIT_OBJECT_0 {
		q.armed = false
	}
	return err
}

func (c *conn) completions(q *queue, results []result) ([]result, error) {
	for {
		if err := c.status(); err != nil {
			return nil, err
		}
		timeout, err := q.timeout()
		if err != nil {
			return nil, err
		}
		n, err := q.dequeue(&c.fn, results)
		if err != nil {
			return nil, c.fail(err)
		}
		if n > 0 {
			return results[:n], nil
		}
		if err := q.wait(&c.fn, timeout); err != nil {
			return nil, c.fail(err)
		}
	}
}
