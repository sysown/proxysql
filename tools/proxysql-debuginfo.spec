# The runtime ELF files have already been split by the packaging entry point.
# This package contains only the detached DWARF files, so do not strip them.
%global debug_package %{nil}
%global __strip /bin/true
%global __spec_install_post %{nil}
# The build-ID paths are already generated from the matching runtime ELF.
%global _build_id_links none

Name: %{symbol_name}
Version: %{version}
Release: 1
Summary: Debug symbols for ProxySQL
License: GPL-3.0-only
URL: https://proxysql.com/
Source: %{name}-%{version}.tar.gz
Requires: proxysql = %{version}-%{release}

%description
Detached debug symbols for the matching ProxySQL build.

%prep
%setup -q -n symbols

%build

%install
mkdir -p %{buildroot}
cp -a usr %{buildroot}/

%files
%defattr(-,root,root,-)
%license /usr/share/licenses/%{name}/
/usr/lib/debug/.build-id/
