# packaging/rpm/irc-serve.spec -- irc-serve for Fedora/COPR.
#
# Mirrors packaging/debian/ one mechanism at a time: systemd unit via the
# %systemd_* macros, the arguments file as %config(noreplace) so upgrades never
# clobber operator edits, and the irc-serve system user via
# %sysusers_create_compat. Only Source0 comes from the network; Source1-3 are
# the sibling files in this directory, submitted to COPR alongside the spec.
Name:           irc-serve
Version:        1.0.5
Release:        1%{?dist}
Summary:        Federated modern-spec IRC server in C
License:        AGPL-3.0-or-later
URL:            https://github.com/tweak-wiki/irc-serve
Source0:        https://github.com/tweak-wiki/irc-serve/archive/refs/tags/v%{version}.tar.gz
Source1:        irc-serve.service
Source2:        irc-serve.sysusers
Source3:        irc-serve-sysconfig

BuildRequires:  cmake >= 3.20
BuildRequires:  gcc
BuildRequires:  make
BuildRequires:  systemd-rpm-macros
Requires(pre):  shadow-utils
%{?systemd_requires}

%description
Federated modern-spec IRC server in C: performance-first, minimal memory
footprint, federated nodes. This build has no transport encryption
(-DWITH_TLS=OFF, no third-party runtime dependency); see SECURITY.md in the
source tree for the transport-encryption layer.

%prep
%autosetup -n irc-serve-%{version}

%build
# The same configure line as packaging/debian/rules and packaging/arch/PKGBUILD.
%cmake -DBUILD_TESTING=ON -DWITH_TLS=OFF
%cmake_build

%install
%cmake_install
install -D -m 644 %{SOURCE1} %{buildroot}%{_unitdir}/irc-serve.service
install -D -m 644 %{SOURCE2} %{buildroot}%{_sysusersdir}/irc-serve.conf
install -D -m 644 %{SOURCE3} %{buildroot}%{_sysconfdir}/sysconfig/irc-serve

%pre
%sysusers_create_compat %{_sysusersdir}/irc-serve.conf

%post
%systemd_post irc-serve.service

%preun
%systemd_preun irc-serve.service

%postun
%systemd_postun_with_restart irc-serve.service

%files
%{_bindir}/irc-serve
%{_unitdir}/irc-serve.service
%{_sysusersdir}/irc-serve.conf
%config(noreplace) %{_sysconfdir}/sysconfig/irc-serve
%license LICENSE
%doc README.md NOTICE

%changelog
* Wed Dec 09 2026 TheFirstIstari <euphonium.ashe.f@gmail.com> - 1.0.5-1
- Federation correctness batch (#789-#796, #804)

* Tue Dec 08 2026 TheFirstIstari <euphonium.ashe.f@gmail.com> - 1.0.4-1
- Local MODE -b replies un-inverted (#792)

* Tue Dec 08 2026 TheFirstIstari <euphonium.ashe.f@gmail.com> - 1.0.3-1
- Flood FIN, compliance batch, vectors; version bump (mirrors the deb).
* Mon Dec 07 2026 TheFirstIstari <euphonium.ashe.f@gmail.com> - 1.0.2-1
- Audit fixes; version bump (mirrors the deb).
* Sun Dec 07 2026 TheFirstIstari <euphonium.ashe.f@gmail.com> - 1.0.1-1
- First COPR shape: mirrors the deb (unit, conffile, sysusers user).
