// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"context"
	"encoding/binary"
	"errors"
	"syscall"
	"time"
)

// The product packages only little-endian arm64 and x86_64. The Android constructor
// rejects other architectures before using this native-endian route-netlink transport.
const (
	fraPriority       = 6
	fraMark           = 10
	fraSuppressGroup  = 13
	fraSuppressPrefix = 14
	fraTable          = 15
	fraMask           = 16
	fraPad            = 18
	fraProtocol       = 21
	// linux/netlink.h NLM_F_DUMP_INTR. Go's syscall table has it on arm64
	// but not amd64, so x86_64 host tests and GSI builds cannot use the
	// syscall constant.
	nlmFDumpIntr          = 0x10
	maxNetlinkDumpRetries = 5
	netlinkDumpBackoff    = 25 * time.Millisecond
)

var errNetlinkDumpInterrupted = errors.New("interrupted rule inventory")

func decodeKernelRule(data []byte) (liveRule, error) {
	if len(data) < 12 {
		return liveRule{}, errors.New("short kernel rule")
	}
	// fib_rule_hdr: family, dst_len, src_len, tos, table, res1, res2, action, flags.
	result := liveRule{table: int(data[4]), simple: data[1] == 0 && data[2] == 0 && data[3] == 0 && data[7] == 1 && binary.LittleEndian.Uint32(data[8:12]) == 0}
	hasMark, hasMask := false, false
	attributes := data[12:]
	seen := map[uint16]bool{}
	for len(attributes) > 0 {
		if len(attributes) < 4 {
			return result, errors.New("truncated rule attribute")
		}
		length := int(binary.LittleEndian.Uint16(attributes[:2]))
		kind := binary.LittleEndian.Uint16(attributes[2:4])
		if length < 4 || length > len(attributes) || kind&0xc000 != 0 || seen[kind] {
			return result, errors.New("invalid or duplicate rule attribute")
		}
		seen[kind] = true
		value := attributes[4:length]
		number := uint32(0)
		switch kind {
		case fraPriority, fraMark, fraMask, fraTable, fraSuppressGroup, fraSuppressPrefix:
			if len(value) != 4 {
				return result, errors.New("invalid numeric rule attribute")
			}
			number = binary.LittleEndian.Uint32(value)
		}
		switch kind {
		case fraPriority:
			result.priority = int(number)
		case fraTable:
			result.table = int(number)
		case fraMark:
			result.mark = uint64(number)
			hasMark = true
		case fraMask:
			result.mask = uint64(number)
			hasMask = true
		case fraSuppressGroup, fraSuppressPrefix:
			if number != 0xffffffff {
				result.simple = false
			}
		case fraProtocol:
			if len(value) != 1 {
				return result, errors.New("invalid rule protocol")
			}
		case fraPad:
			for _, v := range value {
				if v != 0 {
					result.simple = false
				}
			}
		default:
			result.simple = false // UID ranges, interfaces, source/destination and unknown selectors.
		}
		aligned := (length + 3) &^ 3
		if aligned > len(attributes) {
			return result, errors.New("misaligned rule attribute")
		}
		attributes = attributes[aligned:]
	}
	// Kernel rules with a mark but no mask compare all mark bits.
	if hasMark && !hasMask {
		result.mask = 0xffffffff
	}
	if !hasMark && hasMask && result.mask != 0 {
		result.mark = 0
	}
	return result, nil
}

func dumpKernelRules(ctx context.Context, family int) ([]liveRule, error) {
	for attempt := 0; attempt < maxNetlinkDumpRetries; attempt++ {
		rules, err := dumpKernelRulesOnce(ctx, family)
		if !errors.Is(err, errNetlinkDumpInterrupted) {
			return rules, err
		}
		if attempt+1 == maxNetlinkDumpRetries {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(netlinkDumpBackoff):
		}
	}
	return nil, errNetlinkDumpInterrupted
}

func dumpKernelRulesOnce(ctx context.Context, family int) ([]liveRule, error) {
	af := syscall.AF_INET
	if family == 6 {
		af = syscall.AF_INET6
	} else if family != 4 {
		return nil, errors.New("unsupported IP family")
	}
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, err
	}
	local, err := syscall.Getsockname(fd)
	if err != nil {
		return nil, err
	}
	pid := local.(*syscall.SockaddrNetlink).Pid
	timeout := 5 * time.Second
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < timeout {
		timeout = time.Until(deadline)
	}
	if timeout <= 0 {
		return nil, context.DeadlineExceeded
	}
	// Clamp positive timeouts to at least 1ms so NsecToTimeval never truncates to 0
	// (which Linux treats as an infinite SO_RCVTIMEO).
	if timeout < time.Millisecond {
		timeout = time.Millisecond
	}
	value := syscall.NsecToTimeval(timeout.Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &value); err != nil {
		return nil, err
	}
	request := make([]byte, 28)
	binary.LittleEndian.PutUint32(request[:4], uint32(len(request)))
	binary.LittleEndian.PutUint16(request[4:6], syscall.RTM_GETRULE)
	binary.LittleEndian.PutUint16(request[6:8], syscall.NLM_F_DUMP|syscall.NLM_F_REQUEST)
	binary.LittleEndian.PutUint32(request[8:12], 1)
	binary.LittleEndian.PutUint32(request[12:16], pid)
	request[16] = uint8(af)
	for {
		err = syscall.Sendto(fd, request, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK})
		if err != syscall.EINTR {
			break
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
	}
	if err != nil {
		return nil, err
	}
	buffer := make([]byte, 64*1024)
	total := 0
	var result []liveRule
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var size, flags int
		var from syscall.Sockaddr
		for {
			size, _, flags, from, err = syscall.Recvmsg(fd, buffer, nil, 0)
			if err != syscall.EINTR {
				break
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
		}
		if err != nil {
			return nil, err
		}
		source, ok := from.(*syscall.SockaddrNetlink)
		if !ok || source.Pid != 0 || flags&syscall.MSG_TRUNC != 0 || size == 0 {
			return nil, errors.New("invalid route netlink response")
		}
		total += size
		if total > 2*1024*1024 {
			return nil, errors.New("rule inventory exceeds limit")
		}
		messages, err := syscall.ParseNetlinkMessage(buffer[:size])
		if err != nil {
			return nil, err
		}
		for _, message := range messages {
			if message.Header.Flags&nlmFDumpIntr != 0 {
				return nil, errNetlinkDumpInterrupted
			}
			if message.Header.Seq != 1 || message.Header.Pid != pid {
				return nil, errors.New("mismatched rule inventory")
			}
			switch message.Header.Type {
			case syscall.NLMSG_DONE:
				if len(message.Data) >= 4 && binary.LittleEndian.Uint32(message.Data[:4]) != 0 {
					return nil, errors.New("kernel could not complete rule inventory")
				}
				return result, nil
			case syscall.NLMSG_ERROR:
				return nil, errors.New("kernel rejected rule inventory")
			case syscall.RTM_NEWRULE:
				if len(message.Data) == 0 || message.Data[0] != uint8(af) {
					return nil, errors.New("rule family mismatch")
				}
				rule, err := decodeKernelRule(message.Data)
				if err != nil {
					return nil, err
				}
				result = append(result, rule)
			default:
				return nil, errors.New("unexpected rule inventory message")
			}
		}
	}
}
